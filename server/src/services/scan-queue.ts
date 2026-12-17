import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { and, eq } from 'drizzle-orm';
import {
  SEVERITY_WEIGHT,
  type AffectedPackage,
  type QueueStatusDto,
  type ScanDto,
  type ScanStatus,
  type ScanTrigger,
  type TargetLayer,
} from '@shielddeck/shared';
import { env } from '../config/env.js';
import { db, sqlite } from '../db/index.js';
import {
  scanSnapshots,
  scans,
  servers,
  targets,
  vulnerabilities,
} from '../db/schema.js';
import { getBooleanSetting } from '../lib/settings-store.js';
import { sseHub } from '../lib/sse.js';
import { cisaKevService } from './cisa-kev.js';
import { discoverServerTargets } from './discovery.js';
import {
  applyDockerInspectToTargets,
  checkDockerTargetUpdates,
  inspectRemoteDockerContainers,
} from './docker-update-checker.js';
import {
  persistVerifiedHostKey,
  recordHostKeyMismatchAndAlert,
} from './host-key.js';
import {
  detectUnusedKernelsFromDpkgStatus,
  filterFindingsByActiveKernel,
  mergeUnusedKernelLists,
} from './kernel-filter.js';
import { dispatchScanAlerts, type AlertVulnerability } from './notifier.js';
import {
  addToCounts,
  emptySeverityCounts,
  getScanDtoById,
  listAllIgnoreRules,
  listTargetsWithStats,
  matchIgnoreRule,
  parseTargetMetadata,
} from './queries.js';
import {
  HostKeyMismatchError,
  buildSshConfigFromEncrypted,
  detectRebootRequired,
  downloadRemoteDirectoryFiles,
  downloadRemoteFile,
  execCommand,
  withSshClient,
  type VerifiedHostKey,
} from './ssh-client.js';
import {
  ensureTrivyDbFresh,
  runTrivyFs,
  runTrivyImage,
  runTrivyRootfs,
  type TrivyParsedFinding,
} from './trivy-runner.js';

interface DeduplicatedFinding extends TrivyParsedFinding {
  affectedPackages: AffectedPackage[];
}

function resolveTempDir(scanId: number): string {
  const base =
    process.platform === 'linux' && fs.existsSync(env.scanTempBase)
      ? env.scanTempBase
      : os.tmpdir();
  return path.join(base, `scan-${scanId}`);
}

function buildFingerprint(
  serverId: number,
  targetId: number,
  cveId: string,
): string {
  return `${serverId}::${targetId}::${cveId}`;
}

function comparePrimaryPackage(a: TrivyParsedFinding, b: TrivyParsedFinding): number {
  // Prefer linux-image-* as the primary kernel package label when siblings are grouped
  const aIsImage = a.pkgName.startsWith('linux-image-') ? 1 : 0;
  const bIsImage = b.pkgName.startsWith('linux-image-') ? 1 : 0;
  if (aIsImage !== bIsImage) return bIsImage - aIsImage;

  if (a.isFixable !== b.isFixable) return a.isFixable ? -1 : 1;

  const weightDiff = SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity];
  if (weightDiff !== 0) return weightDiff;

  const lenDiff = a.pkgName.length - b.pkgName.length;
  if (lenDiff !== 0) return lenDiff;

  return a.pkgName.localeCompare(b.pkgName);
}

/**
 * Merge sibling package findings sharing the same CVE ID within a single
 * (serverId, targetId) into one canonical finding while preserving all
 * affected packages in `affectedPackages`.
 */
function deduplicateFindingsByCve(
  findings: TrivyParsedFinding[],
): DeduplicatedFinding[] {
  const grouped = new Map<string, TrivyParsedFinding[]>();
  for (const finding of findings) {
    const key = finding.cveId.trim();
    if (!key) continue;
    const bucket = grouped.get(key);
    if (bucket) bucket.push(finding);
    else grouped.set(key, [finding]);
  }

  const result: DeduplicatedFinding[] = [];
  for (const group of grouped.values()) {
    const sorted = [...group].sort(comparePrimaryPackage);
    const primary = sorted[0];

    let bestSeverity = primary.severity;
    let bestCvssScore = primary.cvssScore;
    let bestCvssVector = primary.cvssVector;
    let bestFixedVersion = primary.fixedVersion;
    let bestTitle = primary.title;
    let bestDescription = primary.description;
    let bestPrimaryUrl = primary.primaryUrl;
    let bestPublishedDate = primary.publishedDate;
    const refSet = new Set<string>();
    const pkgSeen = new Set<string>();
    const affectedPackages: AffectedPackage[] = [];

    for (const item of sorted) {
      if (SEVERITY_WEIGHT[item.severity] > SEVERITY_WEIGHT[bestSeverity]) {
        bestSeverity = item.severity;
      }
      if (
        item.cvssScore !== null &&
        (bestCvssScore === null || item.cvssScore > bestCvssScore)
      ) {
        bestCvssScore = item.cvssScore;
        bestCvssVector = item.cvssVector ?? bestCvssVector;
      }
      if (!bestFixedVersion && item.fixedVersion) {
        bestFixedVersion = item.fixedVersion;
      }
      if (!bestTitle && item.title) bestTitle = item.title;
      if (!bestDescription && item.description) bestDescription = item.description;
      if (!bestPrimaryUrl && item.primaryUrl) bestPrimaryUrl = item.primaryUrl;
      if (!bestPublishedDate && item.publishedDate) bestPublishedDate = item.publishedDate;
      for (const r of item.references) {
        if (refSet.size < 12) refSet.add(r);
      }

      const pkgKey = `${item.pkgName}::${item.installedVersion}::${item.fixedVersion ?? ''}`;
      if (!pkgSeen.has(pkgKey)) {
        pkgSeen.add(pkgKey);
        affectedPackages.push({
          pkgName: item.pkgName,
          installedVersion: item.installedVersion,
          fixedVersion: item.fixedVersion,
          pkgPath: item.pkgPath,
        });
      }
    }

    result.push({
      ...primary,
      severity: bestSeverity,
      cvssScore: bestCvssScore,
      cvssVector: bestCvssVector,
      fixedVersion: bestFixedVersion,
      isFixable: Boolean(bestFixedVersion) || affectedPackages.some((p) => Boolean(p.fixedVersion)),
      title: bestTitle,
      description: bestDescription,
      primaryUrl: bestPrimaryUrl,
      references: Array.from(refSet),
      publishedDate: bestPublishedDate,
      affectedPackages,
    });
  }

  return result;
}

class ScanQueueManager {
  private queue: number[] = [];
  private activeScanId: number | null = null;
  private activeServerName: string | null = null;
  private activeAbortController: AbortController | null = null;
  private cancelledIds = new Set<number>();
  private processing = false;

  getStatus(): QueueStatusDto {
    return {
      activeScanId: this.activeScanId,
      activeServerName: this.activeServerName,
      queuedCount: this.queue.length,
      queuedScanIds: [...this.queue],
    };
  }

  private emitQueueStatus(): void {
    sseHub.broadcast('queue:updated', this.getStatus());
  }

  enqueueServerScan(
    serverId: number,
    trigger: ScanTrigger = 'manual',
    targetId: number | null = null,
    batchId: string | null = null,
  ): ScanDto {
    const server = db
      .select()
      .from(servers)
      .where(eq(servers.id, serverId))
      .get();
    if (!server) {
      throw new Error('Server not found');
    }

    const now = new Date().toISOString();
    const inserted = db
      .insert(scans)
      .values({
        serverId,
        targetId,
        batchId,
        trigger,
        status: 'queued',
        progress: 0,
        currentStep: 'Queued for execution',
        createdAt: now,
      })
      .returning()
      .get();

    this.queue.push(inserted.id);
    const dto = getScanDtoById(inserted.id)!;
    sseHub.broadcast('scan:updated', { scan: dto });
    this.emitQueueStatus();
    void this.processNext();
    return dto;
  }

  enqueueScanAll(trigger: ScanTrigger = 'scan-all'): ScanDto[] {
    const allServers = db.select().from(servers).orderBy(servers.name).all();
    if (allServers.length === 0) {
      return [];
    }
    const batchId = crypto.randomUUID();
    return allServers.map((srv) =>
      this.enqueueServerScan(srv.id, trigger, null, batchId),
    );
  }

  cancelScan(scanId: number): ScanDto {
    const queuedIndex = this.queue.indexOf(scanId);
    const now = new Date().toISOString();

    if (queuedIndex !== -1) {
      this.queue.splice(queuedIndex, 1);
      db.update(scans)
        .set({
          status: 'cancelled',
          currentStep: 'Cancelled while queued',
          finishedAt: now,
        })
        .where(eq(scans.id, scanId))
        .run();
      const dto = getScanDtoById(scanId)!;
      sseHub.broadcast('scan:updated', { scan: dto });
      this.emitQueueStatus();
      return dto;
    }

    if (this.activeScanId === scanId) {
      const alreadyCancelling = this.cancelledIds.has(scanId);
      this.cancelledIds.add(scanId);
      if (!alreadyCancelling) {
        db.update(scans)
          .set({
            currentStep: 'Cancelling scan...',
          })
          .where(eq(scans.id, scanId))
          .run();
        const updatingDto = getScanDtoById(scanId);
        if (updatingDto) {
          sseHub.broadcast('scan:updated', { scan: updatingDto });
        }
      }
      this.activeAbortController?.abort();
      const dto = getScanDtoById(scanId)!;
      return dto;
    }

    const existing = getScanDtoById(scanId);
    if (!existing) {
      throw new Error('Scan not found');
    }

    // Handle orphaned active rows that are no longer tracked in memory
    if (existing.status === 'running' || existing.status === 'queued') {
      db.update(scans)
        .set({
          status: 'cancelled',
          progress: 0,
          currentStep: 'Cancelled',
          errorMessage: 'Scan cancelled by user',
          finishedAt: now,
        })
        .where(eq(scans.id, scanId))
        .run();
      const dto = getScanDtoById(scanId)!;
      sseHub.broadcast('scan:completed', { scan: dto });
      this.emitQueueStatus();
      return dto;
    }

    return existing;
  }

  private async processNext(): Promise<void> {
    if (this.processing) return;
    const nextScanId = this.queue.shift();
    if (nextScanId === undefined) {
      this.activeScanId = null;
      this.activeServerName = null;
      this.emitQueueStatus();
      return;
    }

    this.processing = true;
    this.activeScanId = nextScanId;
    const abortController = new AbortController();
    this.activeAbortController = abortController;

    try {
      await this.executeScan(nextScanId, abortController.signal);
    } catch (err) {
      console.error(`[ShieldDeck] Fatal error in scan #${nextScanId}:`, err);
    } finally {
      this.activeAbortController = null;
      this.cancelledIds.delete(nextScanId);
      this.activeScanId = null;
      this.activeServerName = null;
      this.processing = false;
      this.emitQueueStatus();
      if (this.queue.length > 0) {
        void this.processNext();
      }
    }
  }

  private async executeScan(scanId: number, signal: AbortSignal): Promise<void> {
    const scanRow = db.select().from(scans).where(eq(scans.id, scanId)).get();
    if (!scanRow || scanRow.status === 'cancelled') return;

    const assertNotCancelled = () => {
      if (signal.aborted || this.cancelledIds.has(scanId)) {
        throw new Error('__SCAN_CANCELLED__');
      }
    };

    const server = db
      .select()
      .from(servers)
      .where(eq(servers.id, scanRow.serverId))
      .get();
    if (!server) {
      db.update(scans)
        .set({
          status: 'failed',
          errorMessage: 'Target server no longer exists',
          finishedAt: new Date().toISOString(),
        })
        .where(eq(scans.id, scanId))
        .run();
      return;
    }

    this.activeServerName = server.name;
    this.emitQueueStatus();

    const startMs = Date.now();
    const startedAt = new Date(startMs).toISOString();
    let logsBuffer = '';

    const appendLog = (line: string) => {
      const timestamp = new Date().toISOString();
      const formatted = `[${timestamp.slice(11, 19)}] ${line}`;
      logsBuffer += `${formatted}\n`;
      db.update(scans)
        .set({ logsText: logsBuffer })
        .where(eq(scans.id, scanId))
        .run();
      sseHub.broadcast('scan:log', { scanId, line: formatted, timestamp });
    };

    const updateProgress = (
      progress: number,
      currentStep: string,
      extra?: Partial<typeof scans.$inferInsert>,
    ) => {
      db.update(scans)
        .set({
          progress: Math.max(0, Math.min(100, Math.round(progress))),
          currentStep,
          ...extra,
        })
        .where(eq(scans.id, scanId))
        .run();
      const dto = getScanDtoById(scanId);
      if (dto) {
        sseHub.broadcast('scan:updated', { scan: dto });
      }
    };

    let selectedTargets = scanRow.targetId
      ? db
          .select()
          .from(targets)
          .where(
            and(
              eq(targets.id, scanRow.targetId),
              eq(targets.serverId, server.id),
            ),
          )
          .all()
      : db
          .select()
          .from(targets)
          .where(and(eq(targets.serverId, server.id), eq(targets.pinned, true)))
          .all();

    updateProgress(2, 'Initializing scan job', {
      status: 'running',
      startedAt,
      targetsTotal: selectedTargets.length,
      targetsCompleted: 0,
    });

    appendLog(`Starting security scan #${scanId} for server "${server.name}" (${server.host}:${server.port})`);

    // Auto-discover targets on first scan when no targets exist yet for this server
    if (selectedTargets.length === 0 && !scanRow.targetId) {
      const existingAny = db
        .select({ id: targets.id })
        .from(targets)
        .where(eq(targets.serverId, server.id))
        .limit(1)
        .get();

      if (!existingAny) {
        updateProgress(5, 'Auto-discovering targets over SSH');
        appendLog('No targets discovered yet for this server. Running automatic discovery over SSH...');
        try {
          const discovery = await discoverServerTargets(
            server.id,
            listTargetsWithStats,
            signal,
          );
          appendLog(
            `[discover] Found ${discovery.osFound} OS, ${discovery.dockerFound} Docker, ${discovery.nodejsFound} Node.js target(s).`,
          );
          if (discovery.dockerWarning) {
            appendLog(`[warn] ${discovery.dockerWarning}`);
          }
          selectedTargets = db
            .select()
            .from(targets)
            .where(
              and(eq(targets.serverId, server.id), eq(targets.pinned, true)),
            )
            .all();
          updateProgress(8, 'Targets discovered', {
            targetsTotal: selectedTargets.length,
          });
        } catch (discErr) {
          if (
            signal.aborted ||
            this.cancelledIds.has(scanId) ||
            (discErr instanceof Error && discErr.message === '__SCAN_CANCELLED__')
          ) {
            const finishedAt = new Date().toISOString();
            const durationMs = Date.now() - startMs;
            appendLog('[cancelled] Scan cancelled by user.');
            db.update(scans)
              .set({
                status: 'cancelled',
                progress: 0,
                currentStep: 'Cancelled',
                errorMessage: 'Scan cancelled by user',
                durationMs,
                finishedAt,
                logsText: logsBuffer,
              })
              .where(eq(scans.id, scanId))
              .run();
            const cancelledDto = getScanDtoById(scanId);
            if (cancelledDto) {
              sseHub.broadcast('scan:completed', { scan: cancelledDto });
            }
            return;
          }
          if (discErr instanceof HostKeyMismatchError) {
            const finishedAt = new Date().toISOString();
            const durationMs = Date.now() - startMs;
            appendLog(`[security] ${discErr.message}`);
            db.update(scans)
              .set({
                status: 'failed',
                progress: 100,
                currentStep: 'Blocked: SSH Host Key Mismatch',
                errorMessage: discErr.message,
                durationMs,
                finishedAt,
                logsText: logsBuffer,
              })
              .where(eq(scans.id, scanId))
              .run();
            const failedDto = getScanDtoById(scanId);
            if (failedDto) {
              sseHub.broadcast('scan:completed', { scan: failedDto });
            }
            return;
          }
          const msg =
            discErr instanceof Error
              ? discErr.message
              : 'Automatic target discovery failed';
          appendLog(`[error] Automatic target discovery failed: ${msg}`);
        }
      }
    }

    if (selectedTargets.length === 0) {
      appendLog('No pinned targets found for this server. Run "Discover Targets" first or pin at least one target.');
      const finishedAt = new Date().toISOString();
      db.update(scans)
        .set({
          status: 'completed_with_warnings',
          progress: 100,
          currentStep: 'No pinned targets to scan',
          errorMessage: 'No pinned targets configured on this server',
          durationMs: Date.now() - startMs,
          finishedAt,
          logsText: logsBuffer,
        })
        .where(eq(scans.id, scanId))
        .run();
      const finalDto = getScanDtoById(scanId);
      if (finalDto) {
        sseHub.broadcast('scan:completed', { scan: finalDto });
      }
      return;
    }

    const tempDir = resolveTempDir(scanId);
    fs.mkdirSync(tempDir, { recursive: true });

    let warningsCount = 0;
    let totalNewCount = 0;
    let totalFixedCount = 0;
    let targetsCompleted = 0;
    const newlyDiscoveredAlerts: AlertVulnerability[] = [];
    const ignoreUnfixed = getBooleanSetting('ignore_unfixed_cves', true);
    let activeKernel: string | null = null;
    let detectedUnusedKernels: string[] = [];
    let checkedRebootStatus = false;
    let detectedRebootRequired = false;
    let detectedRebootRequiredPkgs: string[] = [];

    appendLog(
      `[policy] Scan policy: ignore-unfixed=${ignoreUnfixed ? 'enabled' : 'disabled'}, sibling-package CVE deduplication=enabled`,
    );

    try {
      assertNotCancelled();
      updateProgress(8, 'Checking Trivy vulnerability database');
      await ensureTrivyDbFresh(appendLog, false, signal);

      assertNotCancelled();

      const osTargets = selectedTargets.filter((t) => t.type === 'os');
      const nodeTargets = selectedTargets.filter((t) => t.type === 'nodejs');
      const dockerTargets = selectedTargets.filter((t) => t.type === 'docker');

      const stagedOsPaths = new Map<number, string>();
      const stagedNodePaths = new Map<number, string>();

      // Pull OS/Node.js metadata & Docker RepoDigests/Compose labels via a single agentless SSH session
      if (osTargets.length > 0 || nodeTargets.length > 0 || dockerTargets.length > 0) {
        updateProgress(16, `Connecting to ${server.host} via SSH`);
        appendLog(`Establishing agentless SSH connection to ${server.username}@${server.host}:${server.port}...`);
        const latestServer =
          db.select().from(servers).where(eq(servers.id, server.id)).get() ??
          server;
        const sshConfig = buildSshConfigFromEncrypted(latestServer);
        let verifiedHostKey: VerifiedHostKey | null = null;

        await withSshClient(
          sshConfig,
          async (client, hostKey) => {
            verifiedHostKey = hostKey;
            appendLog(
              hostKey
                ? `SSH connection established (host key verified: ${hostKey.algorithm} ${hostKey.fingerprint}). Collecting host metadata...`
                : 'SSH connection established. Collecting host metadata...',
            );

            try {
              const rebootStatus = await detectRebootRequired(client, signal);
              checkedRebootStatus = true;
              detectedRebootRequired = rebootStatus.rebootRequired;
              detectedRebootRequiredPkgs = rebootStatus.rebootRequiredPkgs;
              if (rebootStatus.rebootRequired) {
                const pkgNote =
                  rebootStatus.rebootRequiredPkgs.length > 0
                    ? ` (${rebootStatus.rebootRequiredPkgs.slice(0, 4).join(', ')}${rebootStatus.rebootRequiredPkgs.length > 4 ? ', ...' : ''})`
                    : '';
                appendLog(
                  `[maintenance] Host reboot required to apply pending updates${pkgNote}.`,
                );
              }
            } catch (rebootErr) {
              if (
                signal.aborted ||
                this.cancelledIds.has(scanId) ||
                (rebootErr instanceof Error &&
                  rebootErr.message === '__SCAN_CANCELLED__')
              ) {
                throw new Error('__SCAN_CANCELLED__');
              }
            }

            if (dockerTargets.length > 0) {
              try {
                const inspected = await inspectRemoteDockerContainers(client, signal);
                if (inspected.available) {
                  applyDockerInspectToTargets(server.id, inspected.containers);
                  appendLog(
                    `[ssh] Collected Docker RepoDigests & Compose labels for ${inspected.containers.length} running container(s) (${inspected.arch}).`,
                  );
                }
              } catch (dockerInspectErr) {
                if (
                  signal.aborted ||
                  this.cancelledIds.has(scanId) ||
                  (dockerInspectErr instanceof Error &&
                    dockerInspectErr.message === '__SCAN_CANCELLED__')
                ) {
                  throw new Error('__SCAN_CANCELLED__');
                }
                appendLog(
                  '[warn] Could not refresh Docker inspect metadata over SSH; continuing scan.',
                );
              }
            }

            if (osTargets.length > 0) {
              try {
                const unameRes = await execCommand(
                  client,
                  'uname -r 2>/dev/null || true',
                  10000,
                  signal,
                );
                const kernelStr = unameRes.stdout.trim();
                if (kernelStr && !kernelStr.includes('\n')) {
                  activeKernel = kernelStr;
                  appendLog(`[ssh] Active running kernel: ${activeKernel}`);
                }
              } catch (kernelErr) {
                if (
                  signal.aborted ||
                  this.cancelledIds.has(scanId) ||
                  (kernelErr instanceof Error &&
                    kernelErr.message === '__SCAN_CANCELLED__')
                ) {
                  throw new Error('__SCAN_CANCELLED__');
                }
                appendLog(
                  '[warn] Could not detect running kernel via uname -r; scanning all installed OS packages.',
                );
              }
            }

            for (const target of osTargets) {
              assertNotCancelled();
              const osDir = path.join(tempDir, `os-${target.id}`);
              fs.mkdirSync(osDir, { recursive: true });

              // Pull OS identity files expected by Trivy's rootfs analyzers
              const hasOsRelease = await downloadRemoteFile(
                client,
                '/etc/os-release',
                path.join(osDir, 'etc', 'os-release'),
                signal,
              );
              if (hasOsRelease) {
                const usrLibDir = path.join(osDir, 'usr', 'lib');
                fs.mkdirSync(usrLibDir, { recursive: true });
                fs.copyFileSync(
                  path.join(osDir, 'etc', 'os-release'),
                  path.join(usrLibDir, 'os-release'),
                );
              }

              const optionalOsFiles = [
                ['/etc/lsb-release', path.join(osDir, 'etc', 'lsb-release')],
                ['/etc/debian_version', path.join(osDir, 'etc', 'debian_version')],
                ['/etc/alpine-release', path.join(osDir, 'etc', 'alpine-release')],
                ['/etc/redhat-release', path.join(osDir, 'etc', 'redhat-release')],
              ] as const;

              const stagedIdentityFiles: string[] = [];
              if (hasOsRelease) stagedIdentityFiles.push('etc/os-release');
              for (const [remotePath, localPath] of optionalOsFiles) {
                if (await downloadRemoteFile(client, remotePath, localPath, signal)) {
                  stagedIdentityFiles.push(remotePath.slice(1));
                }
              }

              let hasPkgDb = false;
              if (target.identifier.startsWith('apk:')) {
                hasPkgDb = await downloadRemoteFile(
                  client,
                  '/lib/apk/db/installed',
                  path.join(osDir, 'lib', 'apk', 'db', 'installed'),
                  signal,
                );
              } else if (target.identifier.startsWith('rpm:')) {
                const remoteRpmPath = target.identifier.slice(4) || '/var/lib/rpm/rpmdb.sqlite';
                const rpmBase = path.posix.basename(remoteRpmPath);
                hasPkgDb = await downloadRemoteFile(
                  client,
                  remoteRpmPath,
                  path.join(osDir, 'var', 'lib', 'rpm', rpmBase),
                  signal,
                );
              } else {
                const localDpkgStatus = path.join(osDir, 'var', 'lib', 'dpkg', 'status');
                hasPkgDb = await downloadRemoteFile(
                  client,
                  '/var/lib/dpkg/status',
                  localDpkgStatus,
                  signal,
                );
                if (hasPkgDb && activeKernel) {
                  const unusedFromDpkg = detectUnusedKernelsFromDpkgStatus(
                    localDpkgStatus,
                    activeKernel,
                  );
                  if (unusedFromDpkg.length > 0) {
                    detectedUnusedKernels = mergeUnusedKernelLists(
                      detectedUnusedKernels,
                      unusedFromDpkg,
                    );
                  }
                }
                const statusDCount = await downloadRemoteDirectoryFiles(
                  client,
                  '/var/lib/dpkg/status.d',
                  path.join(osDir, 'var', 'lib', 'dpkg', 'status.d'),
                  500,
                  signal,
                );
                if (statusDCount > 0) {
                  hasPkgDb = true;
                  stagedIdentityFiles.push(`var/lib/dpkg/status.d (${statusDCount})`);
                }
              }

              if ((hasOsRelease || stagedIdentityFiles.length > 0) && hasPkgDb) {
                stagedOsPaths.set(target.id, osDir);
                appendLog(
                  `[ssh] Staged OS metadata for "${target.name}" (${stagedIdentityFiles.join(', ')})`,
                );
              } else {
                appendLog(
                  `[warn] Could not fetch required OS identity or package database for "${target.name}"`,
                );
              }
            }

            for (const target of nodeTargets) {
              assertNotCancelled();
              const meta = parseTargetMetadata(target.metadataJson);
              const nodeDir = path.join(tempDir, `node-${target.id}`);
              fs.mkdirSync(nodeDir, { recursive: true });

              const candidates = meta.lockfile
                ? [meta.lockfile]
                : ['pnpm-lock.yaml', 'yarn.lock', 'package-lock.json'];

              let pulledLockfile: string | null = null;
              for (const candidate of candidates) {
                const ok = await downloadRemoteFile(
                  client,
                  path.posix.join(target.identifier, candidate),
                  path.join(nodeDir, candidate),
                  signal,
                );
                if (ok) {
                  pulledLockfile = candidate;
                  break;
                }
              }

              await downloadRemoteFile(
                client,
                path.posix.join(target.identifier, 'package.json'),
                path.join(nodeDir, 'package.json'),
                signal,
              );

              if (pulledLockfile) {
                stagedNodePaths.set(target.id, nodeDir);
                appendLog(`[ssh] Staged ${pulledLockfile} from ${target.identifier}`);
              } else {
                appendLog(`[warn] Lockfile not found in ${target.identifier}; skipping target.`);
              }
            }
          },
          signal,
        );

        persistVerifiedHostKey(server.id, latestServer, verifiedHostKey);

        db.update(servers)
          .set({
            connectionStatus: 'online',
            lastError: null,
            ...(checkedRebootStatus
              ? {
                  rebootRequired: detectedRebootRequired,
                  rebootRequiredPkgsJson: JSON.stringify(
                    detectedRebootRequiredPkgs,
                  ),
                }
              : {}),
            updatedAt: new Date().toISOString(),
          })
          .where(eq(servers.id, server.id))
          .run();
      }

      // Scan each target sequentially using the central Trivy binary
      const total = selectedTargets.length;
      const ignores = listAllIgnoreRules();

      for (const target of selectedTargets) {
        assertNotCancelled();

        const baseProgress = 25 + Math.round((targetsCompleted / total) * 70);
        updateProgress(baseProgress, `Scanning ${target.type.toUpperCase()}: ${target.name}`, {
          targetsCompleted,
        });

        let findings: TrivyParsedFinding[] = [];
        let warning: string | null = null;
        let failedError: string | null = null;

        try {
          if (target.type === 'os') {
            const staged = stagedOsPaths.get(target.id);
            if (!staged) {
              warning = 'OS package metadata could not be downloaded over SSH.';
            } else {
              const out = await runTrivyRootfs(staged, appendLog, signal, ignoreUnfixed);
              findings = out.findings;
              warning = out.warning;
            }
          } else if (target.type === 'nodejs') {
            const staged = stagedNodePaths.get(target.id);
            if (!staged) {
              warning = `No supported lockfile found in ${target.identifier}.`;
            } else {
              const out = await runTrivyFs(staged, appendLog, signal, ignoreUnfixed);
              findings = out.findings;
              warning = out.warning;
            }
          } else if (target.type === 'docker') {
            const out = await runTrivyImage(
              target.identifier,
              appendLog,
              signal,
              ignoreUnfixed,
            );
            findings = out.findings;
            warning = out.warning;
          }
        } catch (err) {
          if (
            signal.aborted ||
            this.cancelledIds.has(scanId) ||
            (err instanceof Error && err.message === '__SCAN_CANCELLED__')
          ) {
            throw new Error('__SCAN_CANCELLED__');
          }
          failedError =
            err instanceof Error ? err.message : 'Unexpected scanner error';
          appendLog(`[error] Target "${target.name}" failed: ${failedError}`);
        }

        assertNotCancelled();

        const now = new Date().toISOString();

        if (failedError) {
          warningsCount += 1;
          db.update(targets)
            .set({
              lastScanStatus: 'failed',
              lastScanError: failedError,
              lastScannedAt: now,
              updatedAt: now,
            })
            .where(eq(targets.id, target.id))
            .run();
        } else if (warning) {
          warningsCount += 1;
          db.update(targets)
            .set({
              lastScanStatus: 'warning',
              lastScanError: warning,
              lastScannedAt: now,
              updatedAt: now,
            })
            .where(eq(targets.id, target.id))
            .run();
        } else {
          // 1. Apply scan policy safety-net filter for unfixed CVEs
          let processedFindings = ignoreUnfixed
            ? findings.filter((f) => f.isFixable)
            : findings;

          // 2. Exclude unused old Linux kernel packages from OS findings
          if (target.type === 'os' && activeKernel) {
            const kernelFiltered = filterFindingsByActiveKernel(
              processedFindings,
              activeKernel,
            );
            processedFindings = kernelFiltered.kept;
            if (kernelFiltered.unusedKernels.length > 0) {
              detectedUnusedKernels = mergeUnusedKernelLists(
                detectedUnusedKernels,
                kernelFiltered.unusedKernels,
              );
            }
            if (kernelFiltered.excludedCount > 0) {
              appendLog(
                `[filter] Excluded ${kernelFiltered.excludedCount} finding(s) from unused old kernel packages (${detectedUnusedKernels.join(', ')}); active kernel is ${activeKernel}.`,
              );
            }
          }

          // 3. Deduplicate sibling packages sharing the same CVE ID within this target
          const rawCount = processedFindings.length;
          const dedupedFindings = deduplicateFindingsByCve(processedFindings);
          if (rawCount > dedupedFindings.length) {
            appendLog(
              `[dedup] Grouped ${rawCount} package finding(s) into ${dedupedFindings.length} unique CVE(s) for "${target.name}".`,
            );
          }

          const diff = this.reconcileTargetFindings(
            scanId,
            server.id,
            target.id,
            target.type as TargetLayer,
            dedupedFindings,
            now,
          );
          totalNewCount += diff.newFindings.length;
          totalFixedCount += diff.fixedCount;

          for (const f of diff.newFindings) {
            const ignored = matchIgnoreRule(
              {
                cveId: f.cveId,
                pkgName: f.pkgName,
                serverId: server.id,
                targetId: target.id,
              },
              ignores,
            );
            if (!ignored) {
              newlyDiscoveredAlerts.push({
                cveId: f.cveId,
                pkgName: f.pkgName,
                installedVersion: f.installedVersion,
                fixedVersion: f.fixedVersion,
                severity: f.severity,
                targetName: target.name,
                layer: target.type,
                isFixable: f.isFixable,
              });
            }
          }

          db.update(targets)
            .set({
              lastScanStatus: dedupedFindings.length === 0 ? 'clean' : 'vulnerable',
              lastScanError: null,
              lastScannedAt: now,
              updatedAt: now,
            })
            .where(eq(targets.id, target.id))
            .run();

          appendLog(
            `[done] ${target.name}: ${dedupedFindings.length} open CVE(s) (+${diff.newFindings.length} new, -${diff.fixedCount} fixed)`,
          );
        }

        targetsCompleted += 1;
      }

      assertNotCancelled();

      // Refresh Docker registry digest updates (lightweight HEAD requests, never fails scan)
      if (dockerTargets.length > 0) {
        try {
          const updateSummary = await checkDockerTargetUpdates({
            serverId: server.id,
            targetIds: dockerTargets.map((t) => t.id),
            onLog: appendLog,
          });
          appendLog(
            `[updates] Docker digest check: ${updateSummary.updatesAvailable} update(s) available, ${updateSummary.upToDate} up to date, ${updateSummary.skippedLocal} local build(s) skipped.`,
          );
        } catch {
          appendLog('[warn] Docker registry update check skipped due to network error.');
        }
      }

      // Persist active kernel & unused old kernels if OS targets were scanned
      if (osTargets.length > 0 && activeKernel) {
        if (detectedUnusedKernels.length > 0) {
          appendLog(
            `[maintenance] ${detectedUnusedKernels.length} unused old kernel(s) detected on disk (${detectedUnusedKernels.join(', ')}). Clean up with: sudo apt autoremove --purge -y`,
          );
        }
        db.update(servers)
          .set({
            activeKernel,
            unusedKernelsJson: JSON.stringify(detectedUnusedKernels),
            updatedAt: new Date().toISOString(),
          })
          .where(eq(servers.id, server.id))
          .run();
      }

      // Compute final server-wide open counts (excluding ignored)
      const openVulns = db
        .select({
          serverId: vulnerabilities.serverId,
          targetId: vulnerabilities.targetId,
          cveId: vulnerabilities.cveId,
          pkgName: vulnerabilities.pkgName,
          severity: vulnerabilities.severity,
          isFixable: vulnerabilities.isFixable,
          isKev: vulnerabilities.isKev,
        })
        .from(vulnerabilities)
        .where(
          and(
            eq(vulnerabilities.serverId, server.id),
            eq(vulnerabilities.status, 'open'),
          ),
        )
        .all();

      const counts = emptySeverityCounts();
      for (const v of openVulns) {
        if (matchIgnoreRule(v, ignores)) continue;
        addToCounts(counts, v.severity, v.isFixable, v.isKev);
      }

      const finishedAt = new Date().toISOString();
      const durationMs = Date.now() - startMs;
      const finalStatus: ScanStatus =
        warningsCount > 0 ? 'completed_with_warnings' : 'completed';

      appendLog(
        `Scan #${scanId} finished in ${(durationMs / 1000).toFixed(1)}s — Critical: ${counts.critical}, High: ${counts.high}, Medium: ${counts.medium}, Low: ${counts.low} (+${totalNewCount} new, -${totalFixedCount} fixed).`,
      );

      db.update(scans)
        .set({
          status: finalStatus,
          progress: 100,
          currentStep:
            warningsCount > 0
              ? `Completed with ${warningsCount} warning(s)`
              : 'Completed',
          targetsCompleted,
          criticalCount: counts.critical,
          highCount: counts.high,
          mediumCount: counts.medium,
          lowCount: counts.low,
          fixableCount: counts.fixable,
          newCount: totalNewCount,
          fixedCount: totalFixedCount,
          durationMs,
          finishedAt,
          logsText: logsBuffer,
        })
        .where(eq(scans.id, scanId))
        .run();

      db.update(servers)
        .set({ lastScannedAt: finishedAt, updatedAt: finishedAt })
        .where(eq(servers.id, server.id))
        .run();

      db.insert(scanSnapshots)
        .values({
          scanId,
          serverId: server.id,
          recordedAt: finishedAt,
          criticalCount: counts.critical,
          highCount: counts.high,
          mediumCount: counts.medium,
          lowCount: counts.low,
          fixableCount: counts.fixable,
          totalOpen: counts.total,
        })
        .run();

      const completedDto = getScanDtoById(scanId);
      if (completedDto) {
        sseHub.broadcast('scan:completed', { scan: completedDto });
      }

      if (newlyDiscoveredAlerts.length > 0) {
        await dispatchScanAlerts({
          serverName: server.name,
          scanId,
          newFindings: newlyDiscoveredAlerts,
        });
      }
    } catch (err) {
      const finishedAt = new Date().toISOString();
      const durationMs = Date.now() - startMs;
      const isCancelled =
        signal.aborted ||
        this.cancelledIds.has(scanId) ||
        (err instanceof Error && err.message === '__SCAN_CANCELLED__');
      const isHostKeyMismatch = err instanceof HostKeyMismatchError;
      const errorMessage = isCancelled
        ? 'Scan cancelled by user'
        : err instanceof Error
          ? err.message
          : 'Scan failed unexpectedly';

      appendLog(
        isCancelled
          ? '[cancelled] Scan cancelled by user.'
          : isHostKeyMismatch
            ? `[security] ${errorMessage}`
            : `[fatal] ${errorMessage}`,
      );

      db.update(scans)
        .set({
          status: isCancelled ? 'cancelled' : 'failed',
          progress: isCancelled ? 0 : 100,
          currentStep: isCancelled
            ? 'Cancelled'
            : isHostKeyMismatch
              ? 'Blocked: SSH Host Key Mismatch'
              : 'Failed',
          targetsCompleted,
          errorMessage,
          durationMs,
          finishedAt,
          logsText: logsBuffer,
        })
        .where(eq(scans.id, scanId))
        .run();

      if (isHostKeyMismatch) {
        await recordHostKeyMismatchAndAlert(server, err, 'scan');
      } else if (!isCancelled && errorMessage.toLowerCase().includes('ssh')) {
        db.update(servers)
          .set({
            connectionStatus: 'offline',
            lastError: errorMessage,
            updatedAt: finishedAt,
          })
          .where(eq(servers.id, server.id))
          .run();
      }

      const failedDto = getScanDtoById(scanId);
      if (failedDto) {
        sseHub.broadcast('scan:completed', { scan: failedDto });
      }
    } finally {
      try {
        fs.rmSync(tempDir, { recursive: true, force: true });
      } catch (cleanupErr) {
        console.error(`[ShieldDeck] Failed to clean temp dir ${tempDir}:`, cleanupErr);
      }
    }
  }

  private reconcileTargetFindings(
    scanId: number,
    serverId: number,
    targetId: number,
    layer: TargetLayer,
    findings: DeduplicatedFinding[],
    now: string,
  ): { newFindings: DeduplicatedFinding[]; fixedCount: number } {
    const existingRows = db
      .select({
        id: vulnerabilities.id,
        fingerprint: vulnerabilities.fingerprint,
        cveId: vulnerabilities.cveId,
        status: vulnerabilities.status,
        firstSeenAt: vulnerabilities.firstSeenAt,
      })
      .from(vulnerabilities)
      .where(
        and(
          eq(vulnerabilities.serverId, serverId),
          eq(vulnerabilities.targetId, targetId),
        ),
      )
      .all();

    const existingByFp = new Map(existingRows.map((row) => [row.fingerprint, row]));
    const existingByCve = new Map<string, typeof existingRows>();
    for (const row of existingRows) {
      const list = existingByCve.get(row.cveId);
      if (list) list.push(row);
      else existingByCve.set(row.cveId, [row]);
    }

    const seenFingerprints = new Set<string>();
    const seenCves = new Set<string>();
    const newFindings: DeduplicatedFinding[] = [];
    let fixedCount = 0;

    const applyTransaction = sqlite.transaction(() => {
      for (const finding of findings) {
        const fp = buildFingerprint(serverId, targetId, finding.cveId);
        if (seenFingerprints.has(fp)) continue;
        seenFingerprints.add(fp);
        seenCves.add(finding.cveId);

        const kev = cisaKevService.lookup(finding.cveId);
        const affectedJson = JSON.stringify(finding.affectedPackages);
        const existingCanonical = existingByFp.get(fp);

        if (existingCanonical) {
          const wasFixed = existingCanonical.status === 'fixed';
          db.update(vulnerabilities)
            .set({
              lastScanId: scanId,
              pkgName: finding.pkgName,
              pkgPath: finding.pkgPath,
              installedVersion: finding.installedVersion,
              fixedVersion: finding.fixedVersion,
              affectedPackagesJson: affectedJson,
              isFixable: finding.isFixable,
              isKev: kev.isKev,
              kevDueDate: kev.kevDueDate,
              knownRansomware: kev.knownRansomware,
              severity: finding.severity,
              cvssScore: finding.cvssScore,
              cvssVector: finding.cvssVector,
              title: finding.title,
              description: finding.description,
              primaryUrl: finding.primaryUrl,
              referencesJson: JSON.stringify(finding.references),
              publishedDate: finding.publishedDate,
              status: 'open',
              lastSeenAt: now,
              fixedAt: null,
            })
            .where(eq(vulnerabilities.id, existingCanonical.id))
            .run();

          // Clean up any leftover legacy sibling rows for this same CVE
          for (const legacy of existingByCve.get(finding.cveId) ?? []) {
            if (legacy.id !== existingCanonical.id) {
              db.delete(vulnerabilities)
                .where(eq(vulnerabilities.id, legacy.id))
                .run();
            }
          }

          if (wasFixed) {
            newFindings.push(finding);
          }
        } else {
          // Check if legacy per-package rows existed for this CVE (smooth migration)
          const legacyRows = existingByCve.get(finding.cveId) ?? [];
          let earliestFirstSeen = now;
          let hadOpenLegacy = false;
          for (const legacy of legacyRows) {
            if (legacy.firstSeenAt < earliestFirstSeen) {
              earliestFirstSeen = legacy.firstSeenAt;
            }
            if (legacy.status === 'open') {
              hadOpenLegacy = true;
            }
            db.delete(vulnerabilities)
              .where(eq(vulnerabilities.id, legacy.id))
              .run();
          }

          db.insert(vulnerabilities)
            .values({
              fingerprint: fp,
              serverId,
              targetId,
              lastScanId: scanId,
              layer,
              cveId: finding.cveId,
              pkgName: finding.pkgName,
              pkgPath: finding.pkgPath,
              installedVersion: finding.installedVersion,
              fixedVersion: finding.fixedVersion,
              affectedPackagesJson: affectedJson,
              isFixable: finding.isFixable,
              isKev: kev.isKev,
              kevDueDate: kev.kevDueDate,
              knownRansomware: kev.knownRansomware,
              severity: finding.severity,
              cvssScore: finding.cvssScore,
              cvssVector: finding.cvssVector,
              title: finding.title,
              description: finding.description,
              primaryUrl: finding.primaryUrl,
              referencesJson: JSON.stringify(finding.references),
              publishedDate: finding.publishedDate,
              status: 'open',
              firstSeenAt: earliestFirstSeen,
              lastSeenAt: now,
              fixedAt: null,
            })
            .run();

          if (!hadOpenLegacy) {
            newFindings.push(finding);
          }
        }
      }

      // Mark disappeared canonical findings as fixed; prune legacy multi-package rows cleanly
      const countedFixedCves = new Set<string>();
      for (const row of existingRows) {
        if (seenCves.has(row.cveId)) continue;
        const canonicalFp = buildFingerprint(serverId, targetId, row.cveId);
        const isLegacyRow = row.fingerprint !== canonicalFp;

        if (isLegacyRow) {
          // Delete obsolete legacy multi-package rows to keep SQLite compact
          db.delete(vulnerabilities)
            .where(eq(vulnerabilities.id, row.id))
            .run();
          if (row.status === 'open' && !countedFixedCves.has(row.cveId)) {
            countedFixedCves.add(row.cveId);
            fixedCount += 1;
          }
        } else if (row.status === 'open') {
          db.update(vulnerabilities)
            .set({
              status: 'fixed',
              fixedAt: now,
            })
            .where(eq(vulnerabilities.id, row.id))
            .run();
          if (!countedFixedCves.has(row.cveId)) {
            countedFixedCves.add(row.cveId);
            fixedCount += 1;
          }
        }
      }
    });

    applyTransaction();

    return { newFindings, fixedCount };
  }
}

export const scanQueue = new ScanQueueManager();
