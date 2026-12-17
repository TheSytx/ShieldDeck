import { and, eq, inArray } from 'drizzle-orm';
import type { Client as Ssh2Client } from 'ssh2';
import type { DockerUpdateCheckSummary } from '@shielddeck/shared';
import { db } from '../db/index.js';
import { servers, targets } from '../db/schema.js';
import {
  parseDockerImageRef,
  parseWwwAuthenticate,
  resolveRegistryCredential,
} from './registry-credentials.js';
import {
  persistVerifiedHostKey,
  recordHostKeyMismatchAndAlert,
} from './host-key.js';
import {
  HostKeyMismatchError,
  buildSshConfigFromEncrypted,
  execCommand,
  withSshClient,
} from './ssh-client.js';

const MANIFEST_ACCEPT_HEADER = [
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.docker.distribution.manifest.v2+json',
  'application/vnd.oci.image.manifest.v1+json',
].join(', ');

const CHECK_TIMEOUT_MS = 12_000;
const DIGEST_CACHE_TTL_MS = 10 * 60 * 1000;
const MAX_CONCURRENCY = 4;

interface DigestCacheEntry {
  expiresAt: number;
  topDigest: string | null;
  platformDigest: string | null;
}

const remoteDigestCache = new Map<string, DigestCacheEntry>();

export interface InspectedDockerContainer {
  containerName: string;
  imageRef: string;
  containerId: string;
  imageId: string;
  localDigest: string | null;
  composeWorkDir: string | null;
  composeService: string | null;
  imageArch: string;
}

export interface DockerInspectOutcome {
  available: boolean;
  warning: string | null;
  arch: string;
  containers: InspectedDockerContainer[];
}

export function normalizeDockerArch(rawArch: string): string {
  const lower = rawArch.trim().toLowerCase();
  if (lower === 'x86_64' || lower === 'amd64') return 'amd64';
  if (lower === 'aarch64' || lower === 'arm64') return 'arm64';
  if (lower.startsWith('armv7') || lower === 'armhf') return 'arm';
  if (lower === 'i386' || lower === 'i686') return '386';
  return lower || 'amd64';
}

function cleanTemplateVal(val: string | undefined): string | null {
  if (!val) return null;
  const trimmed = val.trim();
  if (!trimmed || trimmed === '<no value>') return null;
  return trimmed;
}

function extractDigestFromRepoDigests(
  repoDigestsRaw: string | undefined,
  imageRef: string,
): string | null {
  if (!repoDigestsRaw) return null;
  let entries: string[] = [];
  const trimmed = repoDigestsRaw.trim();
  if (trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        entries = parsed
          .filter((s): s is string => typeof s === 'string')
          .map((s) => s.trim())
          .filter(Boolean);
      }
    } catch {
      // fall through
    }
  } else if (trimmed && trimmed !== 'null') {
    entries = trimmed
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }
  if (entries.length === 0) return null;

  const parsedRef = parseDockerImageRef(imageRef);
  if (parsedRef.isLocalOnly) return null;

  // Prefer RepoDigest matching the image repository name when multiple tags exist
  const repoShort = parsedRef.repository.replace(/^library\//, '');
  for (const entry of entries) {
    const atIdx = entry.indexOf('@sha256:');
    if (atIdx === -1) continue;
    const prefix = entry.slice(0, atIdx).toLowerCase();
    if (
      prefix.endsWith(parsedRef.repository.toLowerCase()) ||
      prefix.endsWith(repoShort.toLowerCase())
    ) {
      return entry.slice(atIdx + 1).trim();
    }
  }

  for (const entry of entries) {
    const atIdx = entry.indexOf('@sha256:');
    if (atIdx !== -1) {
      return entry.slice(atIdx + 1).trim();
    }
  }

  return null;
}

/**
 * Collect running containers, RepoDigests, Compose labels, and host architecture
 * over an existing SSH connection in a single shell command.
 */
export async function inspectRemoteDockerContainers(
  client: Ssh2Client,
  signal?: AbortSignal,
): Promise<DockerInspectOutcome> {
  const script = [
    'ARCH=$(uname -m 2>/dev/null || echo "x86_64")',
    'echo "ARCH:$ARCH"',
    'if ! command -v docker >/dev/null 2>&1; then echo "__NO_DOCKER__"; exit 0; fi',
    'IDS=$(docker ps -q 2>&1)',
    'RC=$?',
    'if [ $RC -ne 0 ]; then echo "__DOCKER_ERR__:$IDS"; exit 0; fi',
    'if [ -z "$IDS" ]; then exit 0; fi',
    'docker inspect --format \'CONTAINER:{{.Name}}\t{{.Config.Image}}\t{{.Id}}\t{{.Image}}\t{{index .Config.Labels "com.docker.compose.project.working_dir"}}\t{{index .Config.Labels "com.docker.compose.service"}}\' $IDS 2>/dev/null || true',
    'IMG_IDS=$(docker inspect --format \'{{.Image}}\' $IDS 2>/dev/null | sort -u)',
    'if [ -n "$IMG_IDS" ]; then docker image inspect --format \'IMAGE:{{.Id}}\t{{json .RepoDigests}}\' $IMG_IDS 2>/dev/null || true; fi',
  ].join('\n');

  const res = await execCommand(client, script, 20_000, signal);
  const lines = res.stdout.split(/\r?\n/);

  let arch = 'amd64';
  const rawContainers: Array<{
    name: string;
    imageRef: string;
    containerId: string;
    imageId: string;
    composeWorkDir: string | null;
    composeService: string | null;
  }> = [];
  const imageDigests = new Map<string, string>();

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;

    if (line.startsWith('ARCH:')) {
      arch = normalizeDockerArch(line.slice(5));
      continue;
    }
    if (line === '__NO_DOCKER__') {
      return {
        available: false,
        warning: 'Docker is not installed on this host; container discovery skipped.',
        arch,
        containers: [],
      };
    }
    if (line.startsWith('__DOCKER_ERR__:')) {
      return {
        available: false,
        warning:
          'Docker daemon could not be queried (permission denied or daemon stopped); container discovery skipped.',
        arch,
        containers: [],
      };
    }
    if (line.startsWith('CONTAINER:')) {
      const parts = line.slice(10).split('\t');
      const name = (parts[0] ?? '').replace(/^\/+/, '').trim();
      const imageRef = (parts[1] ?? '').trim();
      const containerId = (parts[2] ?? '').slice(0, 12);
      const imageId = (parts[3] ?? '').trim();
      const composeWorkDir = cleanTemplateVal(parts[4]);
      const composeService = cleanTemplateVal(parts[5]);
      if (imageRef) {
        rawContainers.push({
          name,
          imageRef,
          containerId,
          imageId,
          composeWorkDir,
          composeService,
        });
      }
      continue;
    }
    if (line.startsWith('IMAGE:')) {
      const rest = line.slice(6);
      const tabIdx = rest.indexOf('\t');
      if (tabIdx !== -1) {
        const imgId = rest.slice(0, tabIdx).trim();
        const digests = rest.slice(tabIdx + 1).trim();
        if (imgId) {
          imageDigests.set(imgId, digests);
        }
      }
    }
  }

  const containers: InspectedDockerContainer[] = rawContainers.map((c) => ({
    containerName: c.name,
    imageRef: c.imageRef,
    containerId: c.containerId,
    imageId: c.imageId,
    localDigest: extractDigestFromRepoDigests(
      imageDigests.get(c.imageId),
      c.imageRef,
    ),
    composeWorkDir: c.composeWorkDir,
    composeService: c.composeService,
    imageArch: arch,
  }));

  return {
    available: true,
    warning: null,
    arch,
    containers,
  };
}

/**
 * Update stored Docker target metadata (localDigest, composeWorkDir, composeService, imageArch)
 * from a live SSH Docker inspection result.
 */
export function applyDockerInspectToTargets(
  serverId: number,
  containers: InspectedDockerContainer[],
): void {
  if (containers.length === 0) return;

  const byImage = new Map<string, InspectedDockerContainer>();
  for (const c of containers) {
    const existing = byImage.get(c.imageRef);
    if (!existing) {
      byImage.set(c.imageRef, c);
    } else {
      // Prefer an entry that has composeWorkDir or localDigest populated
      if (!existing.composeWorkDir && c.composeWorkDir) {
        existing.composeWorkDir = c.composeWorkDir;
        existing.composeService = c.composeService;
      }
      if (!existing.localDigest && c.localDigest) {
        existing.localDigest = c.localDigest;
      }
    }
  }

  const now = new Date().toISOString();
  const dockerRows = db
    .select({ id: targets.id, identifier: targets.identifier })
    .from(targets)
    .where(and(eq(targets.serverId, serverId), eq(targets.type, 'docker')))
    .all();

  for (const row of dockerRows) {
    const info = byImage.get(row.identifier);
    if (!info) continue;
    db.update(targets)
      .set({
        localDigest: info.localDigest,
        composeWorkDir: info.composeWorkDir,
        composeService: info.composeService,
        imageArch: info.imageArch,
        updatedAt: now,
      })
      .where(eq(targets.id, row.id))
      .run();
  }
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs = CHECK_TIMEOUT_MS,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function fetchManifestWithAuth(
  url: string,
  method: 'HEAD' | 'GET',
  registry: string,
  cachedAuthHeader?: string,
): Promise<{ res: Response; authHeader?: string }> {
  const baseHeaders: Record<string, string> = {
    Accept: MANIFEST_ACCEPT_HEADER,
    'User-Agent': 'ShieldDeck-Digest-Check/1.0',
  };
  if (cachedAuthHeader) {
    baseHeaders.Authorization = cachedAuthHeader;
  }

  const firstRes = await fetchWithTimeout(url, {
    method,
    headers: baseHeaders,
  });

  if (firstRes.status !== 401) {
    return { res: firstRes, authHeader: cachedAuthHeader };
  }

  const wwwAuth = firstRes.headers.get('www-authenticate') ?? '';
  const challenge = parseWwwAuthenticate(wwwAuth);
  const cred = resolveRegistryCredential(registry);
  const basicAuth = cred
    ? 'Basic ' +
      Buffer.from(`${cred.username}:${cred.secret}`, 'utf8').toString('base64')
    : null;

  if (challenge?.scheme === 'bearer' && challenge.params.realm) {
    const tokenUrl = new URL(challenge.params.realm);
    if (challenge.params.service) {
      tokenUrl.searchParams.set('service', challenge.params.service);
    }
    if (challenge.params.scope) {
      tokenUrl.searchParams.set('scope', challenge.params.scope);
    }

    const tokenHeaders: Record<string, string> = {
      Accept: 'application/json',
      'User-Agent': 'ShieldDeck-Digest-Check/1.0',
    };
    if (basicAuth) {
      tokenHeaders.Authorization = basicAuth;
    }

    const tokenRes = await fetchWithTimeout(tokenUrl.toString(), {
      method: 'GET',
      headers: tokenHeaders,
    });
    if (!tokenRes.ok) {
      return { res: tokenRes };
    }

    const tokenData = (await tokenRes.json().catch(() => ({}))) as {
      token?: string;
      access_token?: string;
    };
    const token = tokenData.token || tokenData.access_token;
    if (!token) {
      return { res: firstRes };
    }

    const bearerHeader = `Bearer ${token}`;
    const retryRes = await fetchWithTimeout(url, {
      method,
      headers: {
        ...baseHeaders,
        Authorization: bearerHeader,
      },
    });
    return { res: retryRes, authHeader: bearerHeader };
  }

  if (basicAuth) {
    const retryRes = await fetchWithTimeout(url, {
      method,
      headers: {
        ...baseHeaders,
        Authorization: basicAuth,
      },
    });
    return { res: retryRes, authHeader: basicAuth };
  }

  return { res: firstRes };
}

interface ManifestListJson {
  manifests?: Array<{
    digest?: string;
    mediaType?: string;
    platform?: {
      os?: string;
      architecture?: string;
      variant?: string;
    };
  }>;
}

async function resolveRemoteDigests(
  imageRef: string,
  arch: string,
  localDigest: string,
  forceRefresh = false,
): Promise<{
  ok: boolean;
  updateAvailable: boolean;
  remoteDigest: string | null;
}> {
  const parsed = parseDockerImageRef(imageRef);
  if (parsed.isLocalOnly || !parsed.apiHost) {
    return { ok: false, updateAvailable: false, remoteDigest: null };
  }

  const normalizedArch = normalizeDockerArch(arch);
  const cacheKey = `${parsed.registry}/${parsed.repository}:${parsed.tag}@${normalizedArch}`;

  if (!forceRefresh) {
    const cached = remoteDigestCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      const matches =
        cached.topDigest === localDigest ||
        (cached.platformDigest !== null && cached.platformDigest === localDigest);
      return {
        ok: true,
        updateAvailable: !matches,
        remoteDigest: cached.platformDigest ?? cached.topDigest,
      };
    }
  }

  const manifestUrl = `https://${parsed.apiHost}/v2/${parsed.repository}/manifests/${encodeURIComponent(parsed.tag)}`;
  const { res: headRes, authHeader } = await fetchManifestWithAuth(
    manifestUrl,
    'HEAD',
    parsed.registry,
  );

  if (!headRes.ok) {
    return { ok: false, updateAvailable: false, remoteDigest: null };
  }

  const topDigest = headRes.headers.get('docker-content-digest')?.trim() || null;
  const contentType = (headRes.headers.get('content-type') ?? '').toLowerCase();

  if (!topDigest) {
    return { ok: false, updateAvailable: false, remoteDigest: null };
  }

  // Fast path: top-level index/manifest digest matches local RepoDigest directly
  if (topDigest === localDigest) {
    remoteDigestCache.set(cacheKey, {
      expiresAt: Date.now() + DIGEST_CACHE_TTL_MS,
      topDigest,
      platformDigest: null,
    });
    return { ok: true, updateAvailable: false, remoteDigest: topDigest };
  }

  // Multi-arch accuracy: if registry returned an OCI index or Docker manifest list,
  // inspect the small JSON index to compare the platform-specific manifest digest too.
  let platformDigest: string | null = null;
  const isManifestList =
    contentType.includes('manifest.list') || contentType.includes('image.index');

  if (isManifestList) {
    const { res: getRes } = await fetchManifestWithAuth(
      manifestUrl,
      'GET',
      parsed.registry,
      authHeader,
    );
    if (getRes.ok) {
      const indexJson = (await getRes.json().catch(() => null)) as ManifestListJson | null;
      const manifests = indexJson?.manifests ?? [];
      const matched = manifests.find((m) => {
        const os = (m.platform?.os ?? '').toLowerCase();
        const mArch = normalizeDockerArch(m.platform?.architecture ?? '');
        return os === 'linux' && mArch === normalizedArch && Boolean(m.digest);
      });
      if (matched?.digest) {
        platformDigest = matched.digest.trim();
      }
    }
  }

  remoteDigestCache.set(cacheKey, {
    expiresAt: Date.now() + DIGEST_CACHE_TTL_MS,
    topDigest,
    platformDigest,
  });

  const isUpToDate =
    topDigest === localDigest ||
    (platformDigest !== null && platformDigest === localDigest);

  return {
    ok: true,
    updateAvailable: !isUpToDate,
    remoteDigest: platformDigest ?? topDigest,
  };
}

/**
 * Run lightweight Registry v2 digest update checks across Docker targets.
 * Optionally refreshes SSH `docker inspect` metadata first when requested.
 */
export async function checkDockerTargetUpdates(options?: {
  serverId?: number;
  targetIds?: number[];
  refreshInspectOverSsh?: boolean;
  forceRefresh?: boolean;
  onLog?: (line: string) => void;
}): Promise<DockerUpdateCheckSummary> {
  const now = new Date().toISOString();

  // Optionally refresh Docker inspect metadata over SSH before checking remote digests
  if (options?.refreshInspectOverSsh) {
    const serverRows = options.serverId
      ? db.select().from(servers).where(eq(servers.id, options.serverId)).all()
      : db.select().from(servers).all();

    for (const srv of serverRows) {
      const hasDockerTargets = db
        .select({ id: targets.id })
        .from(targets)
        .where(and(eq(targets.serverId, srv.id), eq(targets.type, 'docker')))
        .limit(1)
        .get();
      if (!hasDockerTargets) continue;

      try {
        await withSshClient(
          buildSshConfigFromEncrypted(srv),
          async (client, hostKey) => {
            persistVerifiedHostKey(srv.id, srv, hostKey);
            const inspected = await inspectRemoteDockerContainers(client);
            if (inspected.available) {
              applyDockerInspectToTargets(srv.id, inspected.containers);
            }
          },
        );
      } catch (err) {
        if (err instanceof HostKeyMismatchError) {
          await recordHostKeyMismatchAndAlert(srv, err, 'test');
        }
        // Silently skip unreachable hosts during lightweight update checks
      }
    }
  }

  const conditions = [eq(targets.type, 'docker')];
  if (options?.serverId !== undefined) {
    conditions.push(eq(targets.serverId, options.serverId));
  }
  if (options?.targetIds && options.targetIds.length > 0) {
    conditions.push(inArray(targets.id, options.targetIds));
  }

  const dockerTargets = db
    .select()
    .from(targets)
    .where(and(...conditions))
    .all();

  const summary: DockerUpdateCheckSummary = {
    checked: 0,
    updatesAvailable: 0,
    upToDate: 0,
    skippedLocal: 0,
    errors: 0,
    checkedAt: now,
  };

  if (dockerTargets.length === 0) {
    return summary;
  }

  // Run checks with bounded concurrency to respect Docker Hub rate limits
  let cursor = 0;
  const worker = async () => {
    while (cursor < dockerTargets.length) {
      const idx = cursor;
      cursor += 1;
      const target = dockerTargets[idx];

      const parsedRef = parseDockerImageRef(target.identifier);
      if (!target.localDigest || parsedRef.isLocalOnly) {
        summary.skippedLocal += 1;
        db.update(targets)
          .set({
            updateAvailable: null,
            remoteDigest: null,
            updateCheckedAt: now,
          })
          .where(eq(targets.id, target.id))
          .run();
        continue;
      }

      try {
        const result = await resolveRemoteDigests(
          target.identifier,
          target.imageArch || 'amd64',
          target.localDigest,
          Boolean(options?.forceRefresh),
        );

        if (!result.ok) {
          summary.errors += 1;
          continue;
        }

        summary.checked += 1;
        if (result.updateAvailable) {
          summary.updatesAvailable += 1;
          options?.onLog?.(
            `[update] Newer image available for ${target.identifier} (${target.localDigest.slice(0, 19)} → ${(result.remoteDigest ?? '').slice(0, 19)})`,
          );
        } else {
          summary.upToDate += 1;
        }

        db.update(targets)
          .set({
            remoteDigest: result.remoteDigest,
            updateAvailable: result.updateAvailable,
            updateCheckedAt: now,
          })
          .where(eq(targets.id, target.id))
          .run();
      } catch {
        summary.errors += 1;
      }
    }
  };

  const workerCount = Math.min(MAX_CONCURRENCY, dockerTargets.length);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));

  return summary;
}
