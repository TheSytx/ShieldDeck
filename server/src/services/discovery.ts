import path from 'node:path';
import { and, eq } from 'drizzle-orm';
import type {
  DiscoveryResult,
  TargetDto,
  TargetLayer,
  TargetMetadata,
} from '@shielddeck/shared';
import { db } from '../db/index.js';
import { servers, targets } from '../db/schema.js';
import {
  checkDockerTargetUpdates,
  inspectRemoteDockerContainers,
} from './docker-update-checker.js';
import {
  persistVerifiedHostKey,
  recordHostKeyMismatchAndAlert,
} from './host-key.js';
import {
  HostKeyMismatchError,
  buildSshConfigFromEncrypted,
  detectRebootRequired,
  execCommand,
  parseOsRelease,
  withSshClient,
  type VerifiedHostKey,
} from './ssh-client.js';

interface DiscoveredItem {
  type: TargetLayer;
  name: string;
  identifier: string;
  metadata: TargetMetadata;
  localDigest?: string | null;
  composeWorkDir?: string | null;
  composeService?: string | null;
  imageArch?: string | null;
}

const EXCLUDED_DIR_NAMES = [
  'node_modules',
  '.git',
  '.cache',
  '.npm',
  '.nvm',
  'dist',
  '.output',
  '.next',
  '.nuxt',
];

const LOCKFILE_PRIORITY: Record<string, number> = {
  'pnpm-lock.yaml': 3,
  'yarn.lock': 2,
  'package-lock.json': 1,
};

function sanitizeScanRoots(raw: string): string[] {
  return raw
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.startsWith('/') && !entry.includes('\n') && !entry.includes("'"));
}

function buildNodeFindCommand(roots: string[]): string {
  const existingRoots = roots
    .map((r) => `'${r}'`)
    .join(' ');

  const pruneNames = EXCLUDED_DIR_NAMES.map((name) => `-name '${name}'`).join(' -o ');

  return [
    `for root in ${existingRoots}; do`,
    `  if [ -d "$root" ] && [ -r "$root" ] && [ -x "$root" ]; then`,
    `    find "$root" -maxdepth 4 \\( -path '/var/lib/docker' -o -path '/var/lib/docker/*' -o -type d \\( ${pruneNames} \\) \\) -prune -o -type f \\( -name 'package-lock.json' -o -name 'pnpm-lock.yaml' -o -name 'yarn.lock' \\) -print 2>/dev/null || true;`,
    `  fi`,
    `done; true`,
  ].join(' ');
}

export async function discoverServerTargets(
  serverId: number,
  getTargetsForServer: (serverId: number) => TargetDto[],
  signal?: AbortSignal,
): Promise<DiscoveryResult> {
  const server = db
    .select()
    .from(servers)
    .where(eq(servers.id, serverId))
    .get();

  if (!server) {
    throw new Error('Server not found');
  }

  const sshConfig = buildSshConfigFromEncrypted(server);
  const discovered: DiscoveredItem[] = [];
  let dockerWarning: string | null = null;
  let osFound = 0;
  let dockerFound = 0;
  let nodejsFound = 0;
  let detectedOsName = server.osName;
  let detectedOsId = server.osId;
  let detectedOsVersion = server.osVersion;
  let detectedDockerAvailable = false;
  let detectedRebootRequired = server.rebootRequired;
  let detectedRebootRequiredPkgs: string[] = [];
  let verifiedHostKey: VerifiedHostKey | null = null;

  try {
    await withSshClient(
      sshConfig,
      async (client, hostKey) => {
        verifiedHostKey = hostKey;
        // 1. OS Packages discovery & reboot-required check
        const osReleaseRes = await execCommand(
          client,
          'cat /etc/os-release 2>/dev/null || true',
          30000,
          signal,
        );
        const parsedOs = parseOsRelease(osReleaseRes.stdout);
        detectedOsName = parsedOs.osName ?? detectedOsName;
        detectedOsId = parsedOs.osId ?? detectedOsId;
        detectedOsVersion = parsedOs.osVersion ?? detectedOsVersion;

        const rebootStatus = await detectRebootRequired(client, signal);
        detectedRebootRequired = rebootStatus.rebootRequired;
        detectedRebootRequiredPkgs = rebootStatus.rebootRequiredPkgs;

        const pkgDbCheck = await execCommand(
          client,
          `if [ -r /var/lib/dpkg/status ]; then echo "dpkg:/var/lib/dpkg/status"; elif [ -r /lib/apk/db/installed ]; then echo "apk:/lib/apk/db/installed"; elif [ -r /var/lib/rpm/rpmdb.sqlite ]; then echo "rpm:/var/lib/rpm/rpmdb.sqlite"; elif [ -r /var/lib/rpm/Packages ]; then echo "rpm:/var/lib/rpm/Packages"; elif [ -r /var/lib/rpm/Packages.db ]; then echo "rpm:/var/lib/rpm/Packages.db"; fi 2>/dev/null || true`,
          30000,
          signal,
        );

    const pkgDb = pkgDbCheck.stdout.trim();
    if (
      pkgDb.startsWith('dpkg:') ||
      pkgDb.startsWith('apk:') ||
      pkgDb.startsWith('rpm:')
    ) {
      const packageManager = pkgDb.startsWith('dpkg:')
        ? 'dpkg'
        : pkgDb.startsWith('apk:')
          ? 'apk'
          : 'rpm';
      discovered.push({
        type: 'os',
        name: `${detectedOsName ?? 'Linux'} OS Packages`,
        identifier: pkgDb,
        metadata: {
          osId: detectedOsId ?? undefined,
          osName: detectedOsName ?? undefined,
          osVersion: detectedOsVersion ?? undefined,
          packageManager,
        },
      });
      osFound = 1;
    }

    // 2. Running Docker containers discovery + RepoDigests & Compose labels
    const dockerInspect = await inspectRemoteDockerContainers(client, signal);
    if (!dockerInspect.available) {
      detectedDockerAvailable = false;
      dockerWarning = dockerInspect.warning;
    } else {
      detectedDockerAvailable = true;
      const seenImages = new Map<
        string,
        {
          containerNames: string[];
          containerId: string;
          localDigest: string | null;
          composeWorkDir: string | null;
          composeService: string | null;
          imageArch: string;
        }
      >();

      for (const c of dockerInspect.containers) {
        const existing = seenImages.get(c.imageRef);
        if (existing) {
          if (c.containerName && !existing.containerNames.includes(c.containerName)) {
            existing.containerNames.push(c.containerName);
          }
          if (!existing.localDigest && c.localDigest) {
            existing.localDigest = c.localDigest;
          }
          if (!existing.composeWorkDir && c.composeWorkDir) {
            existing.composeWorkDir = c.composeWorkDir;
            existing.composeService = c.composeService;
          }
        } else {
          seenImages.set(c.imageRef, {
            containerNames: c.containerName ? [c.containerName] : [],
            containerId: c.containerId,
            localDigest: c.localDigest,
            composeWorkDir: c.composeWorkDir,
            composeService: c.composeService,
            imageArch: c.imageArch,
          });
        }
      }

      for (const [image, info] of seenImages.entries()) {
        const label =
          info.containerNames.length > 0
            ? `${info.containerNames.join(', ')} (${image})`
            : image;
        discovered.push({
          type: 'docker',
          name: label,
          identifier: image,
          metadata: {
            containerName: info.containerNames.join(', '),
            containerId: info.containerId,
            image,
          },
          localDigest: info.localDigest,
          composeWorkDir: info.composeWorkDir,
          composeService: info.composeService,
          imageArch: info.imageArch,
        });
        dockerFound += 1;
      }
    }

    // 3. Node.js lockfile discovery within configured scan roots + SSH user's $HOME
    const roots = sanitizeScanRoots(
      server.scanRoots || '/srv,/opt,/home,/root,/var/www',
    );
    const homeRes = await execCommand(
      client,
      'printf "%s" "$HOME" 2>/dev/null || true',
      10000,
      signal,
    );
    const remoteHome = homeRes.stdout.trim();
    if (
      remoteHome.startsWith('/') &&
      remoteHome !== '/' &&
      !remoteHome.includes('\n') &&
      !remoteHome.includes("'")
    ) {
      const normalizedHome = remoteHome.replace(/\/+$/, '');
      const alreadyCovered = roots.some((root) => {
        const normRoot = root.replace(/\/+$/, '');
        return (
          normalizedHome === normRoot ||
          normalizedHome.startsWith(`${normRoot}/`)
        );
      });
      if (!alreadyCovered) {
        roots.push(normalizedHome);
      }
    }
    if (roots.length > 0) {
      const findRes = await execCommand(
        client,
        buildNodeFindCommand(roots),
        30000,
        signal,
      );

      const byDir = new Map<string, string>();
      for (const rawPath of findRes.stdout.split(/\r?\n/)) {
        const filePath = rawPath.trim();
        if (!filePath || filePath.startsWith('/var/lib/docker')) continue;
        const dir = path.posix.dirname(filePath);
        const filename = path.posix.basename(filePath);
        const priority = LOCKFILE_PRIORITY[filename] ?? 0;
        if (priority === 0) continue;

        const current = byDir.get(dir);
        if (!current || priority > (LOCKFILE_PRIORITY[current] ?? 0)) {
          byDir.set(dir, filename);
        }
      }

      for (const [dir, lockfile] of byDir.entries()) {
        const projectName = path.posix.basename(dir) || dir;
        discovered.push({
          type: 'nodejs',
          name: `${projectName} (${dir})`,
          identifier: dir,
          metadata: {
            lockfile,
            projectName,
          },
        });
        nodejsFound += 1;
      }
    }
    },
      signal,
    );
  } catch (err) {
    if (err instanceof HostKeyMismatchError) {
      await recordHostKeyMismatchAndAlert(server, err, 'discover');
    }
    throw err;
  }

  persistVerifiedHostKey(serverId, server, verifiedHostKey);

  const now = new Date().toISOString();

  // Upsert discovered targets without overwriting existing user pin choices
  for (const item of discovered) {
    const existing = db
      .select()
      .from(targets)
      .where(
        and(
          eq(targets.serverId, serverId),
          eq(targets.type, item.type),
          eq(targets.identifier, item.identifier),
        ),
      )
      .get();

    if (existing) {
      const dockerFields =
        item.type === 'docker'
          ? {
              localDigest: item.localDigest ?? null,
              composeWorkDir: item.composeWorkDir ?? null,
              composeService: item.composeService ?? null,
              imageArch: item.imageArch ?? null,
            }
          : {};
      db.update(targets)
        .set({
          name: item.name,
          metadataJson: JSON.stringify(item.metadata),
          ...dockerFields,
          updatedAt: now,
        })
        .where(eq(targets.id, existing.id))
        .run();
    } else {
      db.insert(targets)
        .values({
          serverId,
          type: item.type,
          name: item.name,
          identifier: item.identifier,
          metadataJson: JSON.stringify(item.metadata),
          localDigest: item.localDigest ?? null,
          composeWorkDir: item.composeWorkDir ?? null,
          composeService: item.composeService ?? null,
          imageArch: item.imageArch ?? null,
          pinned: true,
          manual: false,
          createdAt: now,
          updatedAt: now,
        })
        .run();
    }
  }

  db.update(servers)
    .set({
      osName: detectedOsName,
      osId: detectedOsId,
      osVersion: detectedOsVersion,
      dockerAvailable: detectedDockerAvailable,
      rebootRequired: detectedRebootRequired,
      rebootRequiredPkgsJson: JSON.stringify(detectedRebootRequiredPkgs),
      connectionStatus: 'online',
      lastError: null,
      lastDiscoveredAt: now,
      updatedAt: now,
    })
    .where(eq(servers.id, serverId))
    .run();

  if (dockerFound > 0) {
    try {
      await checkDockerTargetUpdates({ serverId });
    } catch {
      // Never fail discovery if upstream registry digest check fails
    }
  }

  return {
    serverId,
    discoveredAt: now,
    osFound,
    dockerFound,
    nodejsFound,
    dockerWarning,
    targets: getTargetsForServer(serverId),
  };
}
