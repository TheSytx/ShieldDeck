import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { and, eq } from 'drizzle-orm';
import type {
  QueueStatusDto,
  ScanDto,
  ScanStatus,
  ScanTrigger,
  TargetLayer,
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
import { sseHub } from '../lib/sse.js';
import { discoverServerTargets } from './discovery.js';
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
  buildSshConfigFromEncrypted,
  downloadRemoteDirectoryFiles,
  downloadRemoteFile,
  withSshClient,
} from './ssh-client.js';
import {
  ensureTrivyDbFresh,
  runTrivyFs,
  runTrivyImage,
  runTrivyRootfs,
  type TrivyParsedFinding,
} from './trivy-runner.js';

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
  finding: TrivyParsedFinding,
): string {
  return [
    serverId,
    targetId,
    finding.cveId,
    finding.pkgName,
    finding.installedVersion,
    finding.pkgPath ?? '',
  ].join('::');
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

    try {
      assertNotCancelled();
      updateProgress(8, 'Checking Trivy vulnerability database');
      await ensureTrivyDbFresh(appendLog, false, signal);

      assertNotCancelled();

      const osTargets = selectedTargets.filter((t) => t.type === 'os');
      const nodeTargets = selectedTargets.filter((t) => t.type === 'nodejs');

      const stagedOsPaths = new Map<number, string>();
      const stagedNodePaths = new Map<number, string>();

      // Pull OS & Node.js metadata files via a single agentless SSH session
      if (osTargets.length > 0 || nodeTargets.length > 0) {
        updateProgress(16, `Connecting to ${server.host} via SSH`);
        appendLog(`Establishing agentless SSH connection to ${server.username}@${server.host}:${server.port}...`);
        const sshConfig = buildSshConfigFromEncrypted(server);

        await withSshClient(
          sshConfig,
          async (client) => {
            appendLog('SSH connection established. Pulling package metadata via SFTP...');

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
                hasPkgDb = await downloadRemoteFile(
                  client,
                  '/var/lib/dpkg/status',
                  path.join(osDir, 'var', 'lib', 'dpkg', 'status'),
                  signal,
                );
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

        db.update(servers)
          .set({
            connectionStatus: 'online',
            lastError: null,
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
              const out = await runTrivyRootfs(staged, appendLog, signal);
              findings = out.findings;
              warning = out.warning;
            }
          } else if (target.type === 'nodejs') {
            const staged = stagedNodePaths.get(target.id);
            if (!staged) {
              warning = `No supported lockfile found in ${target.identifier}.`;
            } else {
              const out = await runTrivyFs(staged, appendLog, signal);
              findings = out.findings;
              warning = out.warning;
            }
          } else if (target.type === 'docker') {
            const out = await runTrivyImage(target.identifier, appendLog, signal);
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
          const diff = this.reconcileTargetFindings(
            scanId,
            server.id,
            target.id,
            target.type as TargetLayer,
            findings,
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
              lastScanStatus: findings.length === 0 ? 'clean' : 'vulnerable',
              lastScanError: null,
              lastScannedAt: now,
              updatedAt: now,
            })
            .where(eq(targets.id, target.id))
            .run();

          appendLog(
            `[done] ${target.name}: ${findings.length} open CVE(s) (+${diff.newFindings.length} new, -${diff.fixedCount} fixed)`,
          );
        }

        targetsCompleted += 1;
      }

      assertNotCancelled();

      // Compute final server-wide open counts (excluding ignored)
      const openVulns = db
        .select()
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
        addToCounts(counts, v.severity, v.isFixable);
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
      const errorMessage = isCancelled
        ? 'Scan cancelled by user'
        : err instanceof Error
          ? err.message
          : 'Scan failed unexpectedly';

      appendLog(isCancelled ? '[cancelled] Scan cancelled by user.' : `[fatal] ${errorMessage}`);

      db.update(scans)
        .set({
          status: isCancelled ? 'cancelled' : 'failed',
          progress: isCancelled ? 0 : 100,
          currentStep: isCancelled ? 'Cancelled' : 'Failed',
          targetsCompleted,
          errorMessage,
          durationMs,
          finishedAt,
          logsText: logsBuffer,
        })
        .where(eq(scans.id, scanId))
        .run();

      if (!isCancelled && errorMessage.toLowerCase().includes('ssh')) {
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
    findings: TrivyParsedFinding[],
    now: string,
  ): { newFindings: TrivyParsedFinding[]; fixedCount: number } {
    const existingRows = db
      .select()
      .from(vulnerabilities)
      .where(
        and(
          eq(vulnerabilities.serverId, serverId),
          eq(vulnerabilities.targetId, targetId),
        ),
      )
      .all();

    const existingByFp = new Map(existingRows.map((row) => [row.fingerprint, row]));
    const seenFingerprints = new Set<string>();
    const newFindings: TrivyParsedFinding[] = [];
    let fixedCount = 0;

    const applyTransaction = sqlite.transaction(() => {
      for (const finding of findings) {
        const fp = buildFingerprint(serverId, targetId, finding);
        if (seenFingerprints.has(fp)) continue;
        seenFingerprints.add(fp);

        const existing = existingByFp.get(fp);
        if (!existing) {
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
              isFixable: finding.isFixable,
              severity: finding.severity,
              cvssScore: finding.cvssScore,
              cvssVector: finding.cvssVector,
              title: finding.title,
              description: finding.description,
              primaryUrl: finding.primaryUrl,
              referencesJson: JSON.stringify(finding.references),
              publishedDate: finding.publishedDate,
              status: 'open',
              firstSeenAt: now,
              lastSeenAt: now,
              fixedAt: null,
            })
            .run();
          newFindings.push(finding);
        } else {
          const wasFixed = existing.status === 'fixed';
          db.update(vulnerabilities)
            .set({
              lastScanId: scanId,
              fixedVersion: finding.fixedVersion,
              isFixable: finding.isFixable,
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
            .where(eq(vulnerabilities.id, existing.id))
            .run();
          if (wasFixed) {
            newFindings.push(finding);
          }
        }
      }

      for (const row of existingRows) {
        if (row.status === 'open' && !seenFingerprints.has(row.fingerprint)) {
          db.update(vulnerabilities)
            .set({
              status: 'fixed',
              fixedAt: now,
            })
            .where(eq(vulnerabilities.id, row.id))
            .run();
          fixedCount += 1;
        }
      }
    });

    applyTransaction();

    return { newFindings, fixedCount };
  }
}

export const scanQueue = new ScanQueueManager();
