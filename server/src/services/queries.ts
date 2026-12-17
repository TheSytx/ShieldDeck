import { desc, eq } from 'drizzle-orm';
import {
  normalizeSeverity,
  type AffectedPackage,
  type ScanDto,
  type ScanStatus,
  type ScanTrigger,
  type ServerConnectionStatus,
  type ServerDto,
  type SeverityCounts,
  type SshAuthType,
  type TargetDto,
  type TargetLayer,
  type TargetMetadata,
  type TargetScanStatus,
  type VulnerabilityIgnoreDto,
} from '@shielddeck/shared';
import { db } from '../db/index.js';
import {
  scans,
  servers,
  targets,
  vulnerabilities,
  vulnerabilityIgnores,
} from '../db/schema.js';

export function emptySeverityCounts(): SeverityCounts {
  return {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    unknown: 0,
    fixable: 0,
    kev: 0,
    total: 0,
  };
}

export function addToCounts(
  counts: SeverityCounts,
  severity: string,
  isFixable: boolean,
  isKev = false,
): void {
  const norm = normalizeSeverity(severity);
  if (norm === 'CRITICAL') counts.critical += 1;
  else if (norm === 'HIGH') counts.high += 1;
  else if (norm === 'MEDIUM') counts.medium += 1;
  else if (norm === 'LOW') counts.low += 1;
  else counts.unknown += 1;

  if (isFixable) counts.fixable += 1;
  if (isKev) counts.kev += 1;
  counts.total += 1;
}

export function parseStringArray(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.filter((x): x is string => typeof x === 'string')
      : [];
  } catch {
    return [];
  }
}

export function parseAffectedPackages(
  raw: string | null | undefined,
  fallback: AffectedPackage,
): AffectedPackage[] {
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed) && parsed.length > 0) {
        const cleaned = parsed
          .filter(
            (item): item is AffectedPackage =>
              Boolean(item) && typeof item.pkgName === 'string',
          )
          .map((item) => ({
            pkgName: item.pkgName,
            installedVersion:
              typeof item.installedVersion === 'string'
                ? item.installedVersion
                : fallback.installedVersion,
            fixedVersion:
              typeof item.fixedVersion === 'string' ? item.fixedVersion : null,
            pkgPath: typeof item.pkgPath === 'string' ? item.pkgPath : null,
          }));
        if (cleaned.length > 0) return cleaned;
      }
    } catch {
      // Fall back to single package representation
    }
  }
  return [fallback];
}

export function parseTargetMetadata(raw: string | null): TargetMetadata {
  if (!raw) return {};
  try {
    return JSON.parse(raw) as TargetMetadata;
  } catch {
    return {};
  }
}

export function matchIgnoreRule(
  vuln: {
    cveId: string;
    pkgName: string;
    serverId: number;
    targetId: number;
  },
  ignores: VulnerabilityIgnoreDto[],
): VulnerabilityIgnoreDto | null {
  for (const rule of ignores) {
    if (rule.cveId !== vuln.cveId) continue;
    if (rule.pkgName && rule.pkgName !== vuln.pkgName) continue;
    if (rule.serverId !== null && rule.serverId !== vuln.serverId) continue;
    if (rule.targetId !== null && rule.targetId !== vuln.targetId) continue;
    return rule;
  }
  return null;
}

export function listAllIgnoreRules(): VulnerabilityIgnoreDto[] {
  const rows = db
    .select()
    .from(vulnerabilityIgnores)
    .orderBy(desc(vulnerabilityIgnores.createdAt))
    .all();

  return rows.map((row) => ({
    id: row.id,
    cveId: row.cveId,
    pkgName: row.pkgName ?? null,
    serverId: row.serverId ?? null,
    targetId: row.targetId ?? null,
    status: row.status === 'acknowledged' ? 'acknowledged' : 'ignored',
    reason: row.reason,
    createdBy: row.createdBy,
    createdAt: row.createdAt,
  }));
}

export function listServersWithStats(): ServerDto[] {
  const serverRows = db.select().from(servers).orderBy(servers.name).all();
  const targetRows = db.select().from(targets).all();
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
    .where(eq(vulnerabilities.status, 'open'))
    .all();
  const ignores = listAllIgnoreRules();

  const targetCounts = new Map<
    number,
    { total: number; pinned: number; updatesAvailable: number }
  >();
  for (const t of targetRows) {
    const entry = targetCounts.get(t.serverId) ?? {
      total: 0,
      pinned: 0,
      updatesAvailable: 0,
    };
    entry.total += 1;
    if (t.pinned) entry.pinned += 1;
    if (t.type === 'docker' && t.updateAvailable === true) {
      entry.updatesAvailable += 1;
    }
    targetCounts.set(t.serverId, entry);
  }

  const vulnCounts = new Map<number, SeverityCounts>();
  for (const v of openVulns) {
    if (matchIgnoreRule(v, ignores)) continue;
    const entry = vulnCounts.get(v.serverId) ?? emptySeverityCounts();
    addToCounts(entry, v.severity, v.isFixable, v.isKev);
    vulnCounts.set(v.serverId, entry);
  }

  return serverRows.map((s) => {
    const tStats = targetCounts.get(s.id) ?? {
      total: 0,
      pinned: 0,
      updatesAvailable: 0,
    };
    return {
      id: s.id,
      name: s.name,
      host: s.host,
      port: s.port,
      username: s.username,
      authType: (s.authType === 'password' ? 'password' : 'key') as SshAuthType,
      hasPassphrase: Boolean(s.encryptedPassphrase),
      scanRoots: s.scanRoots,
      osName: s.osName ?? null,
      osId: s.osId ?? null,
      osVersion: s.osVersion ?? null,
      activeKernel: s.activeKernel ?? null,
      unusedKernels: parseStringArray(s.unusedKernelsJson),
      rebootRequired: Boolean(s.rebootRequired),
      rebootRequiredPkgs: parseStringArray(s.rebootRequiredPkgsJson),
      hostKeyFingerprint: s.hostKeyFingerprint ?? null,
      hostKeyAlgorithm: s.hostKeyAlgorithm ?? null,
      hostKeyVerifiedAt: s.hostKeyVerifiedAt ?? null,
      hostKeyMismatch: Boolean(s.hostKeyMismatch),
      hostKeyMismatchFingerprint: s.hostKeyMismatchFingerprint ?? null,
      dockerAvailable: s.dockerAvailable,
      scheduleEnabled: s.scheduleEnabled,
      scheduleCron: s.scheduleCron ?? null,
      connectionStatus: (s.connectionStatus as ServerConnectionStatus) || 'unknown',
      lastError: s.lastError ?? null,
      lastTestedAt: s.lastTestedAt ?? null,
      lastDiscoveredAt: s.lastDiscoveredAt ?? null,
      lastScannedAt: s.lastScannedAt ?? null,
      createdAt: s.createdAt,
      updatedAt: s.updatedAt,
      targetCount: tStats.total,
      pinnedTargetCount: tStats.pinned,
      updatesAvailableCount: tStats.updatesAvailable,
      counts: vulnCounts.get(s.id) ?? emptySeverityCounts(),
    };
  });
}

export function listTargetsWithStats(filterServerId?: number): TargetDto[] {
  const serverRows = db.select().from(servers).all();
  const serverMap = new Map(serverRows.map((s) => [s.id, s]));

  const targetRows =
    filterServerId !== undefined
      ? db
          .select()
          .from(targets)
          .where(eq(targets.serverId, filterServerId))
          .orderBy(targets.type, targets.name)
          .all()
      : db.select().from(targets).orderBy(targets.serverId, targets.type, targets.name).all();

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
    .where(eq(vulnerabilities.status, 'open'))
    .all();
  const ignores = listAllIgnoreRules();

  const countMap = new Map<number, SeverityCounts>();
  for (const v of openVulns) {
    if (matchIgnoreRule(v, ignores)) continue;
    const entry = countMap.get(v.targetId) ?? emptySeverityCounts();
    addToCounts(entry, v.severity, v.isFixable, v.isKev);
    countMap.set(v.targetId, entry);
  }

  return targetRows.map((t) => {
    const srv = serverMap.get(t.serverId);
    return {
      id: t.id,
      serverId: t.serverId,
      serverName: srv?.name ?? `Server #${t.serverId}`,
      serverOsId: srv?.osId ?? null,
      type: t.type as TargetLayer,
      name: t.name,
      identifier: t.identifier,
      metadata: parseTargetMetadata(t.metadataJson),
      pinned: t.pinned,
      manual: t.manual,
      lastScanStatus: (t.lastScanStatus as TargetScanStatus | null) ?? null,
      lastScanError: t.lastScanError ?? null,
      lastScannedAt: t.lastScannedAt ?? null,
      localDigest: t.localDigest ?? null,
      remoteDigest: t.remoteDigest ?? null,
      updateAvailable:
        t.updateAvailable === null || t.updateAvailable === undefined
          ? null
          : Boolean(t.updateAvailable),
      updateCheckedAt: t.updateCheckedAt ?? null,
      composeWorkDir: t.composeWorkDir ?? null,
      composeService: t.composeService ?? null,
      imageArch: t.imageArch ?? null,
      createdAt: t.createdAt,
      updatedAt: t.updatedAt,
      counts: countMap.get(t.id) ?? emptySeverityCounts(),
    };
  });
}

export function toScanDto(
  row: typeof scans.$inferSelect,
  serverName: string,
  targetName: string | null,
): ScanDto {
  return {
    id: row.id,
    serverId: row.serverId,
    serverName,
    targetId: row.targetId ?? null,
    targetName,
    batchId: row.batchId ?? null,
    trigger: row.trigger as ScanTrigger,
    status: row.status as ScanStatus,
    progress: row.progress,
    currentStep: row.currentStep ?? null,
    targetsTotal: row.targetsTotal,
    targetsCompleted: row.targetsCompleted,
    criticalCount: row.criticalCount,
    highCount: row.highCount,
    mediumCount: row.mediumCount,
    lowCount: row.lowCount,
    fixableCount: row.fixableCount,
    newCount: row.newCount,
    fixedCount: row.fixedCount,
    durationMs: row.durationMs ?? null,
    errorMessage: row.errorMessage ?? null,
    startedAt: row.startedAt ?? null,
    finishedAt: row.finishedAt ?? null,
    createdAt: row.createdAt,
  };
}

export function getScanDtoById(scanId: number): ScanDto | null {
  const row = db.select().from(scans).where(eq(scans.id, scanId)).get();
  if (!row) return null;
  const server = db
    .select({ name: servers.name })
    .from(servers)
    .where(eq(servers.id, row.serverId))
    .get();
  const target = row.targetId
    ? db
        .select({ name: targets.name })
        .from(targets)
        .where(eq(targets.id, row.targetId))
        .get()
    : null;
  return toScanDto(row, server?.name ?? `Server #${row.serverId}`, target?.name ?? null);
}
