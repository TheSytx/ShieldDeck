import { db } from '../db/index.js';
import {
  appSettings,
  notificationChannels,
  registryCredentials,
  scanSnapshots,
  scans,
  servers,
  targets,
  users,
  vulnerabilities,
  vulnerabilityIgnores,
} from '../db/schema.js';
import { encryptSecret } from '../lib/crypto.js';
import { cisaKevService } from '../services/cisa-kev.js';

function daysAgo(days: number, offsetHours = 0): string {
  const ms = Date.now() - days * 24 * 60 * 60 * 1000 - offsetHours * 60 * 60 * 1000;
  return new Date(ms).toISOString();
}

export function seedDemoDatabase(): void {
  const now = new Date().toISOString();

  // 1. Demo user (auto-authenticated by middleware, never used for password login)
  db.insert(users)
    .values({
      id: 1,
      username: 'demo',
      passwordHash: '$2a$12$demoModeReadOnlyPlaceholderHash0000000000000000000000000',
      createdAt: daysAgo(45),
    })
    .run();

  const dummyKey = encryptSecret('-----BEGIN OPENSSH PRIVATE KEY-----\nDEMO_KEY_DISABLED\n-----END OPENSSH PRIVATE KEY-----');

  // 2. Three realistic online servers with pinned TOFU SSH host keys
  const srvProd = db
    .insert(servers)
    .values({
      name: 'prod-arm-01',
      host: '10.20.0.14',
      port: 22,
      username: 'shielddeck',
      authType: 'key',
      encryptedCredential: dummyKey,
      encryptedPassphrase: null,
      scanRoots: '/srv,/opt,/home,/root,/var/www',
      osName: 'Ubuntu 24.04.2 LTS',
      osId: 'ubuntu',
      osVersion: '24.04',
      activeKernel: '6.8.0-48-generic',
      unusedKernelsJson: JSON.stringify([]),
      rebootRequired: true,
      rebootRequiredPkgsJson: JSON.stringify([
        'linux-image-6.8.0-49-generic',
        'libc6',
      ]),
      hostKeyFingerprint: 'SHA256:k8vQ2xM9pR4nL7wT1yB6cF3jH5dG0sA8eZ2uV4iO9mE',
      hostKeyAlgorithm: 'ssh-ed25519',
      hostKeyVerifiedAt: daysAgo(30),
      hostKeyMismatch: false,
      hostKeyMismatchFingerprint: null,
      dockerAvailable: true,
      scheduleEnabled: true,
      scheduleCron: '0 3 * * *',
      connectionStatus: 'online',
      lastError: null,
      lastTestedAt: daysAgo(0, 1),
      lastDiscoveredAt: daysAgo(0, 2),
      lastScannedAt: daysAgo(0, 2),
      createdAt: daysAgo(35),
      updatedAt: now,
    })
    .returning()
    .get();

  const srvEdge = db
    .insert(servers)
    .values({
      name: 'edge-eu-01',
      host: '10.20.0.21',
      port: 22,
      username: 'shielddeck',
      authType: 'key',
      encryptedCredential: dummyKey,
      encryptedPassphrase: null,
      scanRoots: '/srv,/opt,/home,/var/www',
      osName: 'Ubuntu 24.04.2 LTS',
      osId: 'ubuntu',
      osVersion: '24.04',
      activeKernel: '6.8.0-49-generic',
      unusedKernelsJson: JSON.stringify(['6.8.0-45-generic']),
      rebootRequired: false,
      rebootRequiredPkgsJson: JSON.stringify([]),
      hostKeyFingerprint: 'SHA256:mN3pQ7rS1tU5vW9xY2zA4bC6dE8fG0hI2jK4lM6nO8p',
      hostKeyAlgorithm: 'ssh-ed25519',
      hostKeyVerifiedAt: daysAgo(28),
      hostKeyMismatch: false,
      hostKeyMismatchFingerprint: null,
      dockerAvailable: true,
      scheduleEnabled: true,
      scheduleCron: '30 3 * * *',
      connectionStatus: 'online',
      lastError: null,
      lastTestedAt: daysAgo(0, 1),
      lastDiscoveredAt: daysAgo(0, 3),
      lastScannedAt: daysAgo(0, 3),
      createdAt: daysAgo(32),
      updatedAt: now,
    })
    .returning()
    .get();

  const srvApp = db
    .insert(servers)
    .values({
      name: 'app-us-01',
      host: '10.20.0.35',
      port: 2222,
      username: 'shielddeck',
      authType: 'key',
      encryptedCredential: dummyKey,
      encryptedPassphrase: null,
      scanRoots: '/srv,/opt,/var/www',
      osName: 'Debian GNU/Linux 12 (bookworm)',
      osId: 'debian',
      osVersion: '12',
      activeKernel: '6.1.0-28-cloud-amd64',
      unusedKernelsJson: JSON.stringify([]),
      rebootRequired: false,
      rebootRequiredPkgsJson: JSON.stringify([]),
      hostKeyFingerprint: 'SHA256:qR5sT9uV3wX7yZ1aB5cD9eF3gH7iJ1kL5mN9oP3qR7s',
      hostKeyAlgorithm: 'ssh-ed25519',
      hostKeyVerifiedAt: daysAgo(25),
      hostKeyMismatch: false,
      hostKeyMismatchFingerprint: null,
      dockerAvailable: true,
      scheduleEnabled: false,
      scheduleCron: null,
      connectionStatus: 'online',
      lastError: null,
      lastTestedAt: daysAgo(0, 2),
      lastDiscoveredAt: daysAgo(0, 4),
      lastScannedAt: daysAgo(0, 4),
      createdAt: daysAgo(30),
      updatedAt: now,
    })
    .returning()
    .get();

  // 3. Targets across OS, Docker (Compose + Update available + Excluded local build), and Node.js
  const tProdOs = db
    .insert(targets)
    .values({
      serverId: srvProd.id,
      type: 'os',
      name: 'Ubuntu 24.04.2 LTS OS Packages',
      identifier: 'dpkg:/var/lib/dpkg/status',
      metadataJson: JSON.stringify({
        osId: 'ubuntu',
        osName: 'Ubuntu 24.04.2 LTS',
        osVersion: '24.04',
        packageManager: 'dpkg',
      }),
      pinned: true,
      manual: false,
      lastScanStatus: 'vulnerable',
      lastScannedAt: daysAgo(0, 2),
      createdAt: daysAgo(35),
      updatedAt: now,
    })
    .returning()
    .get();

  const tProdNginx = db
    .insert(targets)
    .values({
      serverId: srvProd.id,
      type: 'docker',
      name: 'nginx-proxy (nginx:1.27-alpine)',
      identifier: 'nginx:1.27-alpine',
      metadataJson: JSON.stringify({
        containerName: 'nginx-proxy',
        containerId: '4a9f1d2e8c01',
        image: 'nginx:1.27-alpine',
      }),
      pinned: true,
      manual: false,
      lastScanStatus: 'vulnerable',
      lastScannedAt: daysAgo(0, 2),
      localDigest: 'sha256:9b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c',
      remoteDigest: 'sha256:f1e2d3c4b5a697887766554433221100ffeeddccbbaa99887766554433221100',
      updateAvailable: true,
      updateCheckedAt: daysAgo(0, 1),
      composeWorkDir: '/opt/stack/ingress',
      composeService: 'nginx-proxy',
      imageArch: 'arm64',
      createdAt: daysAgo(35),
      updatedAt: now,
    })
    .returning()
    .get();

  const tProdPostgres = db
    .insert(targets)
    .values({
      serverId: srvProd.id,
      type: 'docker',
      name: 'postgres-main (postgres:16.4-alpine)',
      identifier: 'postgres:16.4-alpine',
      metadataJson: JSON.stringify({
        containerName: 'postgres-main',
        containerId: '7c2e9f4b1a30',
        image: 'postgres:16.4-alpine',
      }),
      pinned: true,
      manual: false,
      lastScanStatus: 'vulnerable',
      lastScannedAt: daysAgo(0, 2),
      localDigest: 'sha256:12ab34cd56ef789012ab34cd56ef789012ab34cd56ef789012ab34cd56ef7890',
      remoteDigest: 'sha256:12ab34cd56ef789012ab34cd56ef789012ab34cd56ef789012ab34cd56ef7890',
      updateAvailable: false,
      updateCheckedAt: daysAgo(0, 1),
      composeWorkDir: '/opt/stack/db',
      composeService: 'postgres',
      imageArch: 'arm64',
      createdAt: daysAgo(35),
      updatedAt: now,
    })
    .returning()
    .get();

  // Excluded local-only Docker build (demonstrates Excluded badge + no false positive update)
  db.insert(targets)
    .values({
      serverId: srvProd.id,
      type: 'docker',
      name: 'billing-worker (local/billing-worker:latest)',
      identifier: 'local/billing-worker:latest',
      metadataJson: JSON.stringify({
        containerName: 'billing-worker',
        containerId: '9f0e1d2c3b4a',
        image: 'local/billing-worker:latest',
      }),
      pinned: false,
      manual: false,
      lastScanStatus: 'warning',
      lastScanError: 'Image could not be pulled from remote registry (local build)',
      lastScannedAt: daysAgo(3),
      localDigest: null,
      remoteDigest: null,
      updateAvailable: null,
      updateCheckedAt: daysAgo(0, 1),
      composeWorkDir: '/srv/billing',
      composeService: 'worker',
      imageArch: 'arm64',
      createdAt: daysAgo(20),
      updatedAt: now,
    })
    .run();

  const tProdNode = db
    .insert(targets)
    .values({
      serverId: srvProd.id,
      type: 'nodejs',
      name: 'billing-api (/srv/billing-api)',
      identifier: '/srv/billing-api',
      metadataJson: JSON.stringify({
        lockfile: 'package-lock.json',
        projectName: 'billing-api',
      }),
      pinned: true,
      manual: false,
      lastScanStatus: 'vulnerable',
      lastScannedAt: daysAgo(0, 2),
      createdAt: daysAgo(35),
      updatedAt: now,
    })
    .returning()
    .get();

  const tEdgeOs = db
    .insert(targets)
    .values({
      serverId: srvEdge.id,
      type: 'os',
      name: 'Ubuntu 24.04.2 LTS OS Packages',
      identifier: 'dpkg:/var/lib/dpkg/status',
      metadataJson: JSON.stringify({
        osId: 'ubuntu',
        osName: 'Ubuntu 24.04.2 LTS',
        osVersion: '24.04',
        packageManager: 'dpkg',
      }),
      pinned: true,
      manual: false,
      lastScanStatus: 'vulnerable',
      lastScannedAt: daysAgo(0, 3),
      createdAt: daysAgo(32),
      updatedAt: now,
    })
    .returning()
    .get();

  const tEdgeCaddy = db
    .insert(targets)
    .values({
      serverId: srvEdge.id,
      type: 'docker',
      name: 'caddy-edge (caddy:2.8-alpine)',
      identifier: 'caddy:2.8-alpine',
      metadataJson: JSON.stringify({
        containerName: 'caddy-edge',
        containerId: '5b8a7c6d4e3f',
        image: 'caddy:2.8-alpine',
      }),
      pinned: true,
      manual: false,
      lastScanStatus: 'vulnerable',
      lastScannedAt: daysAgo(0, 3),
      localDigest: 'sha256:aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233',
      remoteDigest: 'sha256:ff99ee88dd77cc66bb55aa443322110099887766554433221100ffeeddccbbaa',
      updateAvailable: true,
      updateCheckedAt: daysAgo(0, 1),
      composeWorkDir: '/opt/edge',
      composeService: 'caddy',
      imageArch: 'amd64',
      createdAt: daysAgo(32),
      updatedAt: now,
    })
    .returning()
    .get();

  const tEdgeNode = db
    .insert(targets)
    .values({
      serverId: srvEdge.id,
      type: 'nodejs',
      name: 'edge-gateway (/opt/edge-gateway)',
      identifier: '/opt/edge-gateway',
      metadataJson: JSON.stringify({
        lockfile: 'pnpm-lock.yaml',
        projectName: 'edge-gateway',
      }),
      pinned: true,
      manual: false,
      lastScanStatus: 'vulnerable',
      lastScannedAt: daysAgo(0, 3),
      createdAt: daysAgo(32),
      updatedAt: now,
    })
    .returning()
    .get();

  const tAppOs = db
    .insert(targets)
    .values({
      serverId: srvApp.id,
      type: 'os',
      name: 'Debian GNU/Linux 12 OS Packages',
      identifier: 'dpkg:/var/lib/dpkg/status',
      metadataJson: JSON.stringify({
        osId: 'debian',
        osName: 'Debian GNU/Linux 12 (bookworm)',
        osVersion: '12',
        packageManager: 'dpkg',
      }),
      pinned: true,
      manual: false,
      lastScanStatus: 'vulnerable',
      lastScannedAt: daysAgo(0, 4),
      createdAt: daysAgo(30),
      updatedAt: now,
    })
    .returning()
    .get();

  db.insert(targets)
    .values({
      serverId: srvApp.id,
      type: 'docker',
      name: 'redis-cache (redis:7.2-alpine)',
      identifier: 'redis:7.2-alpine',
      metadataJson: JSON.stringify({
        containerName: 'redis-cache',
        containerId: '3e2d1c0b9a8f',
        image: 'redis:7.2-alpine',
      }),
      pinned: true,
      manual: false,
      lastScanStatus: 'clean',
      lastScannedAt: daysAgo(0, 4),
      localDigest: 'sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff',
      remoteDigest: 'sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff',
      updateAvailable: false,
      updateCheckedAt: daysAgo(0, 1),
      composeWorkDir: '/srv/cache',
      composeService: 'redis',
      imageArch: 'amd64',
      createdAt: daysAgo(30),
      updatedAt: now,
    })
    .run();

  const tAppNode = db
    .insert(targets)
    .values({
      serverId: srvApp.id,
      type: 'nodejs',
      name: 'portal-web (/var/www/portal-web)',
      identifier: '/var/www/portal-web',
      metadataJson: JSON.stringify({
        lockfile: 'yarn.lock',
        projectName: 'portal-web',
      }),
      pinned: true,
      manual: false,
      lastScanStatus: 'vulnerable',
      lastScannedAt: daysAgo(0, 4),
      createdAt: daysAgo(30),
      updatedAt: now,
    })
    .returning()
    .get();

  // 4. Historical Scans + Snapshots over last 30 days (realistic downward remediation curve)
  const historyPoints = [
    { day: 28, srv: srvProd, crit: 5, high: 12, med: 14, low: 8, fixable: 35, newC: 9, fixedC: 2 },
    { day: 25, srv: srvEdge, crit: 3, high: 9, med: 11, low: 6, fixable: 26, newC: 4, fixedC: 5 },
    { day: 22, srv: srvApp, crit: 2, high: 8, med: 10, low: 5, fixable: 22, newC: 3, fixedC: 4 },
    { day: 18, srv: srvProd, crit: 4, high: 10, med: 11, low: 7, fixable: 29, newC: 2, fixedC: 7 },
    { day: 14, srv: srvEdge, crit: 2, high: 7, med: 9, low: 5, fixable: 21, newC: 1, fixedC: 6 },
    { day: 10, srv: srvApp, crit: 2, high: 6, med: 8, low: 4, fixable: 18, newC: 1, fixedC: 4 },
    { day: 6, srv: srvProd, crit: 3, high: 8, med: 9, low: 5, fixable: 23, newC: 2, fixedC: 5 },
    { day: 3, srv: srvEdge, crit: 1, high: 5, med: 6, low: 3, fixable: 14, newC: 0, fixedC: 4 },
    { day: 1, srv: srvApp, crit: 1, high: 4, med: 5, low: 2, fixable: 11, newC: 1, fixedC: 3 },
  ];

  for (const pt of historyPoints) {
    const started = daysAgo(pt.day, 1);
    const finished = daysAgo(pt.day, 0);
    const scanRow = db
      .insert(scans)
      .values({
        serverId: pt.srv.id,
        targetId: null,
        batchId: null,
        trigger: 'scheduled',
        status: 'completed',
        progress: 100,
        currentStep: 'Completed',
        targetsTotal: 4,
        targetsCompleted: 4,
        criticalCount: pt.crit,
        highCount: pt.high,
        mediumCount: pt.med,
        lowCount: pt.low,
        fixableCount: pt.fixable,
        newCount: pt.newC,
        fixedCount: pt.fixedC,
        durationMs: 24_500 + pt.day * 320,
        logsText: [
          `[03:00:01] Starting scheduled security scan for "${pt.srv.name}" (${pt.srv.host}:${pt.srv.port})`,
          `[03:00:02] SSH connection established (host key verified: ssh-ed25519 ${pt.srv.hostKeyFingerprint})`,
          `[03:00:04] [policy] ignore-unfixed=enabled, sibling-package CVE deduplication=enabled`,
          `[03:00:18] Scan finished: ${pt.crit}C / ${pt.high}H / ${pt.med}M / ${pt.low}L (+${pt.newC} new, -${pt.fixedC} fixed)`,
        ].join('\n'),
        startedAt: started,
        finishedAt: finished,
        createdAt: started,
      })
      .returning()
      .get();

    db.insert(scanSnapshots)
      .values({
        scanId: scanRow.id,
        serverId: pt.srv.id,
        recordedAt: finished,
        criticalCount: pt.crit,
        highCount: pt.high,
        mediumCount: pt.med,
        lowCount: pt.low,
        fixableCount: pt.fixable,
        totalOpen: pt.crit + pt.high + pt.med + pt.low,
      })
      .run();
  }

  // Latest scans for all 3 servers
  const latestScanProd = db
    .insert(scans)
    .values({
      serverId: srvProd.id,
      targetId: null,
      batchId: 'demo-batch-latest',
      trigger: 'scan-all',
      status: 'completed',
      progress: 100,
      currentStep: 'Completed',
      targetsTotal: 4,
      targetsCompleted: 4,
      criticalCount: 2,
      highCount: 4,
      mediumCount: 2,
      lowCount: 1,
      fixableCount: 9,
      newCount: 1,
      fixedCount: 3,
      durationMs: 28_400,
      logsText: [
        '[14:00:01] Starting security scan for server "prod-arm-01" (10.20.0.14:22)',
        '[14:00:01] [policy] Scan policy: ignore-unfixed=enabled, sibling-package CVE deduplication=enabled',
        '[14:00:02] SSH connection established (host key verified: ssh-ed25519 SHA256:k8vQ2xM9pR4nL7wT1yB6cF3jH5dG0sA8eZ2uV4iO9mE).',
        '[14:00:03] [maintenance] Host reboot required to apply pending updates (linux-image-6.8.0-49-generic, libc6).',
        '[14:00:03] [ssh] Active running kernel: 6.8.0-48-generic',
        '[14:00:05] [ssh] Collected Docker RepoDigests & Compose labels for 3 running container(s) (arm64).',
        '[14:00:12] [trivy] Ubuntu 24.04.2 LTS OS Packages -> 4 deduplicated CVEs (1 CISA KEV)',
        '[14:00:19] [trivy] nginx-proxy (nginx:1.27-alpine) -> 2 CVEs (upstream digest update available)',
        '[14:00:24] [trivy] postgres-main (postgres:16.4-alpine) -> 1 CVE (tag up to date upstream)',
        '[14:00:29] [trivy] billing-api (/srv/billing-api) -> 2 CVEs',
        '[14:00:29] Scan completed in 28.4s (+1 new, -3 fixed).',
      ].join('\n'),
      startedAt: daysAgo(0, 2),
      finishedAt: daysAgo(0, 2),
      createdAt: daysAgo(0, 2),
    })
    .returning()
    .get();

  const latestScanEdge = db
    .insert(scans)
    .values({
      serverId: srvEdge.id,
      targetId: null,
      batchId: 'demo-batch-latest',
      trigger: 'scan-all',
      status: 'completed',
      progress: 100,
      currentStep: 'Completed',
      targetsTotal: 3,
      targetsCompleted: 3,
      criticalCount: 1,
      highCount: 2,
      mediumCount: 2,
      lowCount: 0,
      fixableCount: 5,
      newCount: 0,
      fixedCount: 2,
      durationMs: 21_700,
      logsText: [
        '[13:00:01] Starting security scan for server "edge-eu-01" (10.20.0.21:22)',
        '[13:00:02] SSH connection established (host key verified: ssh-ed25519 SHA256:mN3pQ7rS1tU5vW9xY2zA4bC6dE8fG0hI2jK4lM6nO8p).',
        '[13:00:03] [ssh] Active running kernel: 6.8.0-49-generic',
        '[13:00:04] [kernel-filter] Excluded 1 unused old kernel on disk (6.8.0-45-generic) from active CVE findings.',
        '[13:00:22] Scan completed in 21.7s (+0 new, -2 fixed).',
      ].join('\n'),
      startedAt: daysAgo(0, 3),
      finishedAt: daysAgo(0, 3),
      createdAt: daysAgo(0, 3),
    })
    .returning()
    .get();

  const latestScanApp = db
    .insert(scans)
    .values({
      serverId: srvApp.id,
      targetId: null,
      batchId: 'demo-batch-latest',
      trigger: 'scan-all',
      status: 'completed',
      progress: 100,
      currentStep: 'Completed',
      targetsTotal: 3,
      targetsCompleted: 3,
      criticalCount: 1,
      highCount: 2,
      mediumCount: 1,
      lowCount: 1,
      fixableCount: 5,
      newCount: 0,
      fixedCount: 1,
      durationMs: 19_200,
      logsText: [
        '[12:00:01] Starting security scan for server "app-us-01" (10.20.0.35:2222)',
        '[12:00:02] SSH connection established (host key verified: ssh-ed25519 SHA256:qR5sT9uV3wX7yZ1aB5cD9eF3gH7iJ1kL5mN9oP3qR7s).',
        '[12:00:03] [ssh] Active running kernel: 6.1.0-28-cloud-amd64',
        '[12:00:20] Scan completed in 19.2s (+0 new, -1 fixed).',
      ].join('\n'),
      startedAt: daysAgo(0, 4),
      finishedAt: daysAgo(0, 4),
      createdAt: daysAgo(0, 4),
    })
    .returning()
    .get();

  for (const s of [latestScanProd, latestScanEdge, latestScanApp]) {
    db.insert(scanSnapshots)
      .values({
        scanId: s.id,
        serverId: s.serverId,
        recordedAt: s.finishedAt!,
        criticalCount: s.criticalCount,
        highCount: s.highCount,
        mediumCount: s.mediumCount,
        lowCount: s.lowCount,
        fixableCount: s.fixableCount,
        totalOpen: s.criticalCount + s.highCount + s.mediumCount + s.lowCount,
      })
      .run();
  }

  // 5. Realistic deduplicated vulnerabilities (3 CISA KEVs, sibling-package groups, OS/Docker/Node.js)
  const demoFindings: Array<typeof vulnerabilities.$inferInsert> = [
    // --- prod-arm-01 OS (KEV #1) ---
    {
      fingerprint: `${srvProd.id}::${tProdOs.id}::CVE-2024-6387`,
      serverId: srvProd.id,
      targetId: tProdOs.id,
      lastScanId: latestScanProd.id,
      layer: 'os',
      cveId: 'CVE-2024-6387',
      pkgName: 'openssh-server',
      pkgPath: null,
      installedVersion: '1:9.6p1-3ubuntu13.2',
      fixedVersion: '1:9.6p1-3ubuntu13.3',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'openssh-server', installedVersion: '1:9.6p1-3ubuntu13.2', fixedVersion: '1:9.6p1-3ubuntu13.3' },
        { pkgName: 'openssh-client', installedVersion: '1:9.6p1-3ubuntu13.2', fixedVersion: '1:9.6p1-3ubuntu13.3' },
        { pkgName: 'openssh-sftp-server', installedVersion: '1:9.6p1-3ubuntu13.2', fixedVersion: '1:9.6p1-3ubuntu13.3' },
      ]),
      isFixable: true,
      isKev: true,
      kevDueDate: '2024-07-22',
      knownRansomware: false,
      severity: 'CRITICAL',
      cvssScore: 8.1,
      cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H',
      title: 'OpenSSH regreSSHion: unauthenticated remote code execution in sshd',
      description: 'A signal handler race condition in OpenSSH server (sshd) allows unauthenticated remote code execution as root on glibc-based Linux systems.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-6387',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-6387']),
      publishedDate: '2024-07-01T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(6),
      lastSeenAt: daysAgo(0, 2),
      fixedAt: null,
    },
    // --- prod-arm-01 OS (Sibling kernel packages +4 pkgs -> demonstrates smart kernel remediation + reboot notice) ---
    {
      fingerprint: `${srvProd.id}::${tProdOs.id}::CVE-2024-26925`,
      serverId: srvProd.id,
      targetId: tProdOs.id,
      lastScanId: latestScanProd.id,
      layer: 'os',
      cveId: 'CVE-2024-26925',
      pkgName: 'linux-image-6.8.0-48-generic',
      pkgPath: null,
      installedVersion: '6.8.0-48.48',
      fixedVersion: '6.8.0-49.49',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'linux-image-6.8.0-48-generic', installedVersion: '6.8.0-48.48', fixedVersion: '6.8.0-49.49' },
        { pkgName: 'linux-headers-6.8.0-48-generic', installedVersion: '6.8.0-48.48', fixedVersion: '6.8.0-49.49' },
        { pkgName: 'linux-modules-6.8.0-48-generic', installedVersion: '6.8.0-48.48', fixedVersion: '6.8.0-49.49' },
        { pkgName: 'linux-modules-extra-6.8.0-48-generic', installedVersion: '6.8.0-48.48', fixedVersion: '6.8.0-49.49' },
        { pkgName: 'linux-tools-6.8.0-48-generic', installedVersion: '6.8.0-48.48', fixedVersion: '6.8.0-49.49' },
      ]),
      isFixable: true,
      isKev: false,
      kevDueDate: null,
      knownRansomware: false,
      severity: 'HIGH',
      cvssScore: 7.8,
      cvssVector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
      title: 'Linux kernel netfilter nf_tables locking race local privilege escalation',
      description: 'Improper mutex handling in nf_tables garbage collection can lead to use-after-free and local privilege escalation.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-26925',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-26925']),
      publishedDate: '2024-05-01T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(12),
      lastSeenAt: daysAgo(0, 2),
      fixedAt: null,
    },
    {
      fingerprint: `${srvProd.id}::${tProdOs.id}::CVE-2024-5535`,
      serverId: srvProd.id,
      targetId: tProdOs.id,
      lastScanId: latestScanProd.id,
      layer: 'os',
      cveId: 'CVE-2024-5535',
      pkgName: 'libssl3t64',
      pkgPath: null,
      installedVersion: '3.0.13-0ubuntu3.1',
      fixedVersion: '3.0.13-0ubuntu3.4',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'libssl3t64', installedVersion: '3.0.13-0ubuntu3.1', fixedVersion: '3.0.13-0ubuntu3.4' },
        { pkgName: 'openssl', installedVersion: '3.0.13-0ubuntu3.1', fixedVersion: '3.0.13-0ubuntu3.4' },
      ]),
      isFixable: true,
      isKev: false,
      kevDueDate: null,
      knownRansomware: false,
      severity: 'MEDIUM',
      cvssScore: 6.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:L',
      title: 'OpenSSL SSL_select_next_proto buffer overread',
      description: 'Calling SSL_select_next_proto with an empty supported client protocols buffer can cause a memory overread.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-5535',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-5535']),
      publishedDate: '2024-06-27T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(14),
      lastSeenAt: daysAgo(0, 2),
      fixedAt: null,
    },
    // --- prod-arm-01 Docker: nginx-proxy (updateAvailable = true) ---
    {
      fingerprint: `${srvProd.id}::${tProdNginx.id}::CVE-2024-7347`,
      serverId: srvProd.id,
      targetId: tProdNginx.id,
      lastScanId: latestScanProd.id,
      layer: 'docker',
      cveId: 'CVE-2024-7347',
      pkgName: 'nginx',
      pkgPath: null,
      installedVersion: '1.27.0-r0',
      fixedVersion: '1.27.1-r0',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'nginx', installedVersion: '1.27.0-r0', fixedVersion: '1.27.1-r0' },
      ]),
      isFixable: true,
      isKev: false,
      kevDueDate: null,
      knownRansomware: false,
      severity: 'HIGH',
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
      title: 'NGINX ngx_http_mp4_module buffer over-read worker crash',
      description: 'Specially crafted MP4 files can trigger a worker process crash via buffer over-read in ngx_http_mp4_module.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-7347',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-7347']),
      publishedDate: '2024-08-14T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(9),
      lastSeenAt: daysAgo(0, 2),
      fixedAt: null,
    },
    {
      fingerprint: `${srvProd.id}::${tProdNginx.id}::CVE-2024-6119`,
      serverId: srvProd.id,
      targetId: tProdNginx.id,
      lastScanId: latestScanProd.id,
      layer: 'docker',
      cveId: 'CVE-2024-6119',
      pkgName: 'libcrypto3',
      pkgPath: null,
      installedVersion: '3.3.1-r2',
      fixedVersion: '3.3.2-r0',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'libcrypto3', installedVersion: '3.3.1-r2', fixedVersion: '3.3.2-r0' },
        { pkgName: 'libssl3', installedVersion: '3.3.1-r2', fixedVersion: '3.3.2-r0' },
      ]),
      isFixable: true,
      isKev: false,
      kevDueDate: null,
      knownRansomware: false,
      severity: 'HIGH',
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
      title: 'OpenSSL X.509 name check invalid memory access',
      description: 'Applications performing certificate name checks may encounter a denial of service when comparing malformed X.509 names.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-6119',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-6119']),
      publishedDate: '2024-09-03T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(8),
      lastSeenAt: daysAgo(0, 2),
      fixedAt: null,
    },
    // --- prod-arm-01 Docker: postgres-main (updateAvailable = false -> demonstrates upstream notice) ---
    {
      fingerprint: `${srvProd.id}::${tProdPostgres.id}::CVE-2024-10979`,
      serverId: srvProd.id,
      targetId: tProdPostgres.id,
      lastScanId: latestScanProd.id,
      layer: 'docker',
      cveId: 'CVE-2024-10979',
      pkgName: 'postgresql16',
      pkgPath: null,
      installedVersion: '16.4-r0',
      fixedVersion: '16.5-r0',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'postgresql16', installedVersion: '16.4-r0', fixedVersion: '16.5-r0' },
      ]),
      isFixable: true,
      isKev: false,
      kevDueDate: null,
      knownRansomware: false,
      severity: 'CRITICAL',
      cvssScore: 8.8,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
      title: 'PostgreSQL PL/Perl environment variable modification arbitrary code execution',
      description: 'Incorrect control of environment variables in PostgreSQL PL/Perl allows an unprivileged database user to execute arbitrary code.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-10979',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-10979']),
      publishedDate: '2024-11-14T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(5),
      lastSeenAt: daysAgo(0, 2),
      fixedAt: null,
    },
    // --- prod-arm-01 Node.js: billing-api ---
    {
      fingerprint: `${srvProd.id}::${tProdNode.id}::CVE-2024-45296`,
      serverId: srvProd.id,
      targetId: tProdNode.id,
      lastScanId: latestScanProd.id,
      layer: 'nodejs',
      cveId: 'CVE-2024-45296',
      pkgName: 'path-to-regexp',
      pkgPath: 'package-lock.json',
      installedVersion: '0.1.7',
      fixedVersion: '0.1.10',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'path-to-regexp', installedVersion: '0.1.7', fixedVersion: '0.1.10', pkgPath: 'package-lock.json' },
      ]),
      isFixable: true,
      isKev: false,
      kevDueDate: null,
      knownRansomware: false,
      severity: 'HIGH',
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
      title: 'path-to-regexp backtracking regular expression ReDoS',
      description: 'Crafted Express route patterns can trigger catastrophic backtracking and CPU exhaustion in path-to-regexp.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-45296',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-45296']),
      publishedDate: '2024-09-09T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(11),
      lastSeenAt: daysAgo(0, 2),
      fixedAt: null,
    },
    {
      fingerprint: `${srvProd.id}::${tProdNode.id}::CVE-2024-39338`,
      serverId: srvProd.id,
      targetId: tProdNode.id,
      lastScanId: latestScanProd.id,
      layer: 'nodejs',
      cveId: 'CVE-2024-39338',
      pkgName: 'axios',
      pkgPath: 'package-lock.json',
      installedVersion: '1.7.2',
      fixedVersion: '1.7.4',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'axios', installedVersion: '1.7.2', fixedVersion: '1.7.4', pkgPath: 'package-lock.json' },
      ]),
      isFixable: true,
      isKev: false,
      kevDueDate: null,
      knownRansomware: false,
      severity: 'MEDIUM',
      cvssScore: 6.1,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
      title: 'Axios SSRF via unexpected protocol-relative URL handling',
      description: 'Server-side Axios requests with path-relative inputs can be redirected to arbitrary hosts.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-39338',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-39338']),
      publishedDate: '2024-08-12T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(15),
      lastSeenAt: daysAgo(0, 2),
      fixedAt: null,
    },
    {
      fingerprint: `${srvProd.id}::${tProdNode.id}::CVE-2024-43796`,
      serverId: srvProd.id,
      targetId: tProdNode.id,
      lastScanId: latestScanProd.id,
      layer: 'nodejs',
      cveId: 'CVE-2024-43796',
      pkgName: 'express',
      pkgPath: 'package-lock.json',
      installedVersion: '4.19.2',
      fixedVersion: '4.20.0',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'express', installedVersion: '4.19.2', fixedVersion: '4.20.0', pkgPath: 'package-lock.json' },
      ]),
      isFixable: true,
      isKev: false,
      kevDueDate: null,
      knownRansomware: false,
      severity: 'LOW',
      cvssScore: 3.7,
      cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N',
      title: 'Express response.redirect XSS with untrusted input',
      description: 'Passing untrusted user input into res.redirect() may execute untrusted script in certain browsers.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-43796',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-43796']),
      publishedDate: '2024-09-10T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(16),
      lastSeenAt: daysAgo(0, 2),
      fixedAt: null,
    },

    // --- edge-eu-01 OS (KEV #2 with +3 sibling pkgs) ---
    {
      fingerprint: `${srvEdge.id}::${tEdgeOs.id}::CVE-2023-4911`,
      serverId: srvEdge.id,
      targetId: tEdgeOs.id,
      lastScanId: latestScanEdge.id,
      layer: 'os',
      cveId: 'CVE-2023-4911',
      pkgName: 'libc6',
      pkgPath: null,
      installedVersion: '2.39-0ubuntu8.1',
      fixedVersion: '2.39-0ubuntu8.3',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'libc6', installedVersion: '2.39-0ubuntu8.1', fixedVersion: '2.39-0ubuntu8.3' },
        { pkgName: 'libc-bin', installedVersion: '2.39-0ubuntu8.1', fixedVersion: '2.39-0ubuntu8.3' },
        { pkgName: 'libc-dev-bin', installedVersion: '2.39-0ubuntu8.1', fixedVersion: '2.39-0ubuntu8.3' },
        { pkgName: 'locales', installedVersion: '2.39-0ubuntu8.1', fixedVersion: '2.39-0ubuntu8.3' },
      ]),
      isFixable: true,
      isKev: true,
      kevDueDate: '2023-12-12',
      knownRansomware: true,
      severity: 'CRITICAL',
      cvssScore: 7.8,
      cvssVector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
      title: 'glibc Looney Tunables: buffer overflow in ld.so GLIBC_TUNABLES',
      description: 'A buffer overflow in the GNU C Library dynamic loader ld.so while processing GLIBC_TUNABLES allows local privilege escalation to root.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2023-4911',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2023-4911']),
      publishedDate: '2023-10-03T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(18),
      lastSeenAt: daysAgo(0, 3),
      fixedAt: null,
    },
    // --- edge-eu-01 Docker: caddy-edge (updateAvailable = true) ---
    {
      fingerprint: `${srvEdge.id}::${tEdgeCaddy.id}::CVE-2024-24790`,
      serverId: srvEdge.id,
      targetId: tEdgeCaddy.id,
      lastScanId: latestScanEdge.id,
      layer: 'docker',
      cveId: 'CVE-2024-24790',
      pkgName: 'stdlib',
      pkgPath: 'usr/bin/caddy',
      installedVersion: 'v1.22.3',
      fixedVersion: 'v1.22.4',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'stdlib', installedVersion: 'v1.22.3', fixedVersion: 'v1.22.4', pkgPath: 'usr/bin/caddy' },
      ]),
      isFixable: true,
      isKev: false,
      kevDueDate: null,
      knownRansomware: false,
      severity: 'HIGH',
      cvssScore: 8.6,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L',
      title: 'Go net/netip IPv4-mapped IPv6 address classification bypass',
      description: 'Various Is methods in net/netip did not work as expected for IPv4-mapped IPv6 addresses.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-24790',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-24790']),
      publishedDate: '2024-06-05T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(10),
      lastSeenAt: daysAgo(0, 3),
      fixedAt: null,
    },
    // --- edge-eu-01 Node.js: edge-gateway ---
    {
      fingerprint: `${srvEdge.id}::${tEdgeNode.id}::CVE-2024-4068`,
      serverId: srvEdge.id,
      targetId: tEdgeNode.id,
      lastScanId: latestScanEdge.id,
      layer: 'nodejs',
      cveId: 'CVE-2024-4068',
      pkgName: 'braces',
      pkgPath: 'pnpm-lock.yaml',
      installedVersion: '3.0.2',
      fixedVersion: '3.0.3',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'braces', installedVersion: '3.0.2', fixedVersion: '3.0.3', pkgPath: 'pnpm-lock.yaml' },
      ]),
      isFixable: true,
      isKev: false,
      kevDueDate: null,
      knownRansomware: false,
      severity: 'HIGH',
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
      title: 'braces uncontrolled resource consumption via unbalanced braces',
      description: 'The npm package braces fails to limit characters when parsing maliciously crafted brace expansion strings.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-4068',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-4068']),
      publishedDate: '2024-05-14T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(14),
      lastSeenAt: daysAgo(0, 3),
      fixedAt: null,
    },
    {
      fingerprint: `${srvEdge.id}::${tEdgeNode.id}::CVE-2024-37890`,
      serverId: srvEdge.id,
      targetId: tEdgeNode.id,
      lastScanId: latestScanEdge.id,
      layer: 'nodejs',
      cveId: 'CVE-2024-37890',
      pkgName: 'ws',
      pkgPath: 'pnpm-lock.yaml',
      installedVersion: '8.16.0',
      fixedVersion: '8.17.1',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'ws', installedVersion: '8.16.0', fixedVersion: '8.17.1', pkgPath: 'pnpm-lock.yaml' },
      ]),
      isFixable: true,
      isKev: false,
      kevDueDate: null,
      knownRansomware: false,
      severity: 'MEDIUM',
      cvssScore: 5.9,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
      title: 'ws denial of service when handling requests with many HTTP headers',
      description: 'A WebSocket server using ws can crash when receiving an HTTP request exceeding server.maxHeadersCount.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-37890',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-37890']),
      publishedDate: '2024-06-17T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(13),
      lastSeenAt: daysAgo(0, 3),
      fixedAt: null,
    },
    // Ignored finding #1 on edge-eu-01
    {
      fingerprint: `${srvEdge.id}::${tEdgeNode.id}::CVE-2024-29041`,
      serverId: srvEdge.id,
      targetId: tEdgeNode.id,
      lastScanId: latestScanEdge.id,
      layer: 'nodejs',
      cveId: 'CVE-2024-29041',
      pkgName: 'express',
      pkgPath: 'pnpm-lock.yaml',
      installedVersion: '4.18.2',
      fixedVersion: '4.19.2',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'express', installedVersion: '4.18.2', fixedVersion: '4.19.2', pkgPath: 'pnpm-lock.yaml' },
      ]),
      isFixable: true,
      isKev: false,
      kevDueDate: null,
      knownRansomware: false,
      severity: 'MEDIUM',
      cvssScore: 6.1,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
      title: 'Express open redirect in malformed URLs',
      description: 'Malformed URLs passed to res.location() can cause open redirects.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-29041',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-29041']),
      publishedDate: '2024-03-25T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(21),
      lastSeenAt: daysAgo(0, 3),
      fixedAt: null,
    },

    // --- app-us-01 OS (KEV #3 with +2 sibling pkgs) ---
    {
      fingerprint: `${srvApp.id}::${tAppOs.id}::CVE-2023-38545`,
      serverId: srvApp.id,
      targetId: tAppOs.id,
      lastScanId: latestScanApp.id,
      layer: 'os',
      cveId: 'CVE-2023-38545',
      pkgName: 'curl',
      pkgPath: null,
      installedVersion: '7.88.1-10+deb12u2',
      fixedVersion: '7.88.1-10+deb12u4',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'curl', installedVersion: '7.88.1-10+deb12u2', fixedVersion: '7.88.1-10+deb12u4' },
        { pkgName: 'libcurl4', installedVersion: '7.88.1-10+deb12u2', fixedVersion: '7.88.1-10+deb12u4' },
        { pkgName: 'libcurl3-gnutls', installedVersion: '7.88.1-10+deb12u2', fixedVersion: '7.88.1-10+deb12u4' },
      ]),
      isFixable: true,
      isKev: true,
      kevDueDate: '2023-11-01',
      knownRansomware: false,
      severity: 'CRITICAL',
      cvssScore: 9.8,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      title: 'curl SOCKS5 heap buffer overflow',
      description: 'A heap-based buffer overflow in curl and libcurl during the SOCKS5 proxy handshake can allow arbitrary code execution.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2023-38545',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2023-38545']),
      publishedDate: '2023-10-11T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(19),
      lastSeenAt: daysAgo(0, 4),
      fixedAt: null,
    },
    {
      fingerprint: `${srvApp.id}::${tAppOs.id}::CVE-2024-45491`,
      serverId: srvApp.id,
      targetId: tAppOs.id,
      lastScanId: latestScanApp.id,
      layer: 'os',
      cveId: 'CVE-2024-45491',
      pkgName: 'libexpat1',
      pkgPath: null,
      installedVersion: '2.5.0-1',
      fixedVersion: '2.5.0-1+deb12u1',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'libexpat1', installedVersion: '2.5.0-1', fixedVersion: '2.5.0-1+deb12u1' },
      ]),
      isFixable: true,
      isKev: false,
      kevDueDate: null,
      knownRansomware: false,
      severity: 'HIGH',
      cvssScore: 8.8,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H',
      title: 'libexpat integer overflow in dtdCopy',
      description: 'Integer overflow in dtdCopy in libexpat allows remote attackers to trigger memory corruption via crafted XML input.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-45491',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-45491']),
      publishedDate: '2024-08-30T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(10),
      lastSeenAt: daysAgo(0, 4),
      fixedAt: null,
    },
    // --- app-us-01 Node.js: portal-web ---
    {
      fingerprint: `${srvApp.id}::${tAppNode.id}::CVE-2024-45812`,
      serverId: srvApp.id,
      targetId: tAppNode.id,
      lastScanId: latestScanApp.id,
      layer: 'nodejs',
      cveId: 'CVE-2024-45812',
      pkgName: 'vite',
      pkgPath: 'yarn.lock',
      installedVersion: '5.3.4',
      fixedVersion: '5.4.6',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'vite', installedVersion: '5.3.4', fixedVersion: '5.4.6', pkgPath: 'yarn.lock' },
      ]),
      isFixable: true,
      isKev: false,
      kevDueDate: null,
      knownRansomware: false,
      severity: 'HIGH',
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
      title: 'Vite server.fs.deny bypass via crafted query parameters',
      description: 'Certain crafted URLs can bypass Vite dev server filesystem access controls.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-45812',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-45812']),
      publishedDate: '2024-09-16T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(7),
      lastSeenAt: daysAgo(0, 4),
      fixedAt: null,
    },
    {
      fingerprint: `${srvApp.id}::${tAppNode.id}::CVE-2024-28863`,
      serverId: srvApp.id,
      targetId: tAppNode.id,
      lastScanId: latestScanApp.id,
      layer: 'nodejs',
      cveId: 'CVE-2024-28863',
      pkgName: 'tar',
      pkgPath: 'yarn.lock',
      installedVersion: '6.2.0',
      fixedVersion: '6.2.1',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'tar', installedVersion: '6.2.0', fixedVersion: '6.2.1', pkgPath: 'yarn.lock' },
      ]),
      isFixable: true,
      isKev: false,
      kevDueDate: null,
      knownRansomware: false,
      severity: 'MEDIUM',
      cvssScore: 6.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H',
      title: 'node-tar unbounded folder creation denial of service',
      description: 'node-tar lacks limits on folder creation depth, allowing crafted tarballs to consume excessive memory.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-28863',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-28863']),
      publishedDate: '2024-03-21T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(17),
      lastSeenAt: daysAgo(0, 4),
      fixedAt: null,
    },
    // Ignored finding #2 on app-us-01
    {
      fingerprint: `${srvApp.id}::${tAppNode.id}::CVE-2024-4067`,
      serverId: srvApp.id,
      targetId: tAppNode.id,
      lastScanId: latestScanApp.id,
      layer: 'nodejs',
      cveId: 'CVE-2024-4067',
      pkgName: 'micromatch',
      pkgPath: 'yarn.lock',
      installedVersion: '4.0.5',
      fixedVersion: '4.0.8',
      affectedPackagesJson: JSON.stringify([
        { pkgName: 'micromatch', installedVersion: '4.0.5', fixedVersion: '4.0.8', pkgPath: 'yarn.lock' },
      ]),
      isFixable: true,
      isKev: false,
      kevDueDate: null,
      knownRansomware: false,
      severity: 'LOW',
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L',
      title: 'micromatch ReDoS in micromatch.braces()',
      description: 'Regex backtracking in micromatch.braces() can cause slowdowns on untrusted glob patterns.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-4067',
      referencesJson: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2024-4067']),
      publishedDate: '2024-05-14T00:00:00Z',
      status: 'open',
      firstSeenAt: daysAgo(20),
      lastSeenAt: daysAgo(0, 4),
      fixedAt: null,
    },
  ];

  for (const row of demoFindings) {
    db.insert(vulnerabilities).values(row).run();
  }

  // 6. Two sample ignore/acknowledge rules
  db.insert(vulnerabilityIgnores)
    .values([
      {
        cveId: 'CVE-2024-29041',
        pkgName: 'express',
        serverId: srvEdge.id,
        targetId: tEdgeNode.id,
        status: 'ignored',
        reason: 'Internal-only reverse proxy; res.location() is never called with user input.',
        createdBy: 'demo',
        createdAt: daysAgo(12),
      },
      {
        cveId: 'CVE-2024-4067',
        pkgName: 'micromatch',
        serverId: srvApp.id,
        targetId: tAppNode.id,
        status: 'acknowledged',
        reason: 'Build-time dev dependency only; not bundled in production assets.',
        createdBy: 'demo',
        createdAt: daysAgo(8),
      },
    ])
    .run();

  // 7. Sample notification channel & private registry credential (masked in UI)
  db.insert(notificationChannels)
    .values({
      name: 'SecOps Discord Alerts',
      type: 'discord',
      encryptedConfig: encryptSecret(
        JSON.stringify({
          webhookUrl: 'https://discord.com/api/webhooks/000000000000000000/demo-webhook-disabled',
        }),
      ),
      enabled: true,
      minSeverity: 'HIGH',
      fixableOnly: true,
      newOnly: true,
      lastSentAt: daysAgo(1),
      lastError: null,
      createdAt: daysAgo(30),
      updatedAt: now,
    })
    .run();

  db.insert(registryCredentials)
    .values({
      name: 'GitHub GHCR',
      registry: 'ghcr.io',
      username: 'shielddeck-bot',
      secretEncrypted: encryptSecret('ghp_demo_token_disabled'),
      createdAt: daysAgo(25),
      updatedAt: now,
    })
    .run();

  // 8. App settings & demo CISA KEV status (no external network call)
  const settingsEntries: Array<[string, string]> = [
    ['global_schedule_enabled', 'true'],
    ['global_schedule_cron', '0 3 * * *'],
    ['ignore_unfixed_cves', 'true'],
    ['retention_days', '90'],
    ['trivy_db_updated_at', daysAgo(0, 1)],
    ['cisa_kev_updated_at', daysAgo(0, 2)],
  ];
  for (const [key, value] of settingsEntries) {
    db.insert(appSettings).values({ key, value, updatedAt: now }).run();
  }

  cisaKevService.seedDemoStatus(1248, daysAgo(0, 2));
}
