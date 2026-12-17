import { desc, eq, gte, inArray } from 'drizzle-orm';
import {
  SEVERITY_WEIGHT,
  normalizeSeverity,
  type AnalyticsResponse,
  type DashboardResponse,
  type TargetLayer,
  type VulnerabilityDto,
} from '@shielddeck/shared';
import { db, sqlite } from '../db/index.js';
import {
  scanSnapshots,
  scans,
  servers,
  targets,
  vulnerabilities,
} from '../db/schema.js';
import {
  addToCounts,
  emptySeverityCounts,
  listAllIgnoreRules,
  listServersWithStats,
  matchIgnoreRule,
  parseAffectedPackages,
  parseStringArray,
  parseTargetMetadata,
  toScanDto,
} from './queries.js';
import { scanQueue } from './scan-queue.js';

function countTotalScans(): number {
  const row = sqlite
    .prepare('SELECT COUNT(*) AS cnt FROM scans')
    .get() as { cnt: number } | undefined;
  return row?.cnt ?? 0;
}

function countCompletedScans(): number {
  const row = sqlite
    .prepare(
      "SELECT COUNT(*) AS cnt FROM scans WHERE status IN ('completed', 'completed_with_warnings')",
    )
    .get() as { cnt: number } | undefined;
  return row?.cnt ?? 0;
}

export function buildDashboardData(): DashboardResponse {
  const allServers = listServersWithStats();
  const targetRows = db.select().from(targets).all();
  const serverMap = new Map(allServers.map((s) => [s.id, s]));
  const targetMap = new Map(targetRows.map((t) => [t.id, t]));
  const ignores = listAllIgnoreRules();

  // Lightweight projection: avoid loading description/references blobs for all open rows
  const openVulns = db
    .select({
      id: vulnerabilities.id,
      serverId: vulnerabilities.serverId,
      targetId: vulnerabilities.targetId,
      cveId: vulnerabilities.cveId,
      pkgName: vulnerabilities.pkgName,
      severity: vulnerabilities.severity,
      isFixable: vulnerabilities.isFixable,
      isKev: vulnerabilities.isKev,
      cvssScore: vulnerabilities.cvssScore,
    })
    .from(vulnerabilities)
    .where(eq(vulnerabilities.status, 'open'))
    .all();

  const totalCounts = emptySeverityCounts();
  let ignoredCount = 0;
  const activeLite: Array<{
    id: number;
    severityWeight: number;
    isKev: boolean;
    isFixable: boolean;
    cvssScore: number;
  }> = [];

  for (const v of openVulns) {
    if (ignores.length > 0 && matchIgnoreRule(v, ignores)) {
      ignoredCount += 1;
      continue;
    }
    const norm = normalizeSeverity(v.severity);
    addToCounts(totalCounts, norm, v.isFixable, v.isKev);
    activeLite.push({
      id: v.id,
      severityWeight: SEVERITY_WEIGHT[norm],
      isKev: v.isKev,
      isFixable: v.isFixable,
      cvssScore: v.cvssScore ?? -1,
    });
  }

  activeLite.sort((a, b) => {
    if (a.isKev !== b.isKev) return a.isKev ? -1 : 1;
    if (b.severityWeight !== a.severityWeight) {
      return b.severityWeight - a.severityWeight;
    }
    if (a.isFixable !== b.isFixable) return a.isFixable ? -1 : 1;
    return b.cvssScore - a.cvssScore;
  });

  const topIds = activeLite.slice(0, 8).map((item) => item.id);
  const topOrder = new Map(topIds.map((id, idx) => [id, idx]));

  const topCritical: VulnerabilityDto[] =
    topIds.length === 0
      ? []
      : db
          .select()
          .from(vulnerabilities)
          .where(inArray(vulnerabilities.id, topIds))
          .all()
          .sort((a, b) => (topOrder.get(a.id) ?? 0) - (topOrder.get(b.id) ?? 0))
          .map((v) => {
            const srv = serverMap.get(v.serverId);
            const tgt = targetMap.get(v.targetId);
            const affectedPackages = parseAffectedPackages(
              v.affectedPackagesJson,
              {
                pkgName: v.pkgName,
                installedVersion: v.installedVersion,
                fixedVersion: v.fixedVersion ?? null,
                pkgPath: v.pkgPath ?? null,
              },
            );
            return {
              id: v.id,
              fingerprint: v.fingerprint,
              serverId: v.serverId,
              serverName: srv?.name ?? `Server #${v.serverId}`,
              serverOsId: srv?.osId ?? null,
              targetId: v.targetId,
              targetName: tgt?.name ?? `Target #${v.targetId}`,
              targetIdentifier: tgt?.identifier ?? '',
              targetMetadata: parseTargetMetadata(tgt?.metadataJson ?? null),
              targetComposeWorkDir: tgt?.composeWorkDir ?? null,
              targetComposeService: tgt?.composeService ?? null,
              targetUpdateAvailable:
                tgt?.updateAvailable === null || tgt?.updateAvailable === undefined
                  ? null
                  : Boolean(tgt.updateAvailable),
              targetLocalDigest: tgt?.localDigest ?? null,
              targetRemoteDigest: tgt?.remoteDigest ?? null,
              lastScanId: v.lastScanId ?? null,
              layer: v.layer as TargetLayer,
              cveId: v.cveId,
              pkgName: v.pkgName,
              pkgPath: v.pkgPath ?? null,
              installedVersion: v.installedVersion,
              fixedVersion: v.fixedVersion ?? null,
              affectedPackages,
              isFixable: v.isFixable,
              isKev: v.isKev,
              kevDueDate: v.kevDueDate ?? null,
              knownRansomware: v.knownRansomware,
              severity: normalizeSeverity(v.severity),
              cvssScore: v.cvssScore ?? null,
              cvssVector: v.cvssVector ?? null,
              title: v.title ?? null,
              description: v.description ?? null,
              primaryUrl: v.primaryUrl ?? null,
              references: parseStringArray(v.referencesJson),
              publishedDate: v.publishedDate ?? null,
              status: 'open' as const,
              firstSeenAt: v.firstSeenAt,
              lastSeenAt: v.lastSeenAt,
              fixedAt: v.fixedAt ?? null,
              ignore: null,
            };
          });

  const recentScanRows = db
    .select()
    .from(scans)
    .orderBy(desc(scans.createdAt))
    .limit(8)
    .all();

  const totalScansCount = countTotalScans();

  const recentScans = recentScanRows.map((row) =>
    toScanDto(
      row,
      serverMap.get(row.serverId)?.name ?? `Server #${row.serverId}`,
      row.targetId ? (targetMap.get(row.targetId)?.name ?? null) : null,
    ),
  );

  const pinnedTargetRows = targetRows.filter((t) => t.pinned);
  const pinnedByLayer = {
    os: pinnedTargetRows.filter((t) => t.type === 'os').length,
    docker: pinnedTargetRows.filter((t) => t.type === 'docker').length,
    nodejs: pinnedTargetRows.filter((t) => t.type === 'nodejs').length,
  };

  return {
    summary: {
      serversTotal: allServers.length,
      serversOnline: allServers.filter((s) => s.connectionStatus === 'online').length,
      pinnedTargets: pinnedTargetRows.length,
      pinnedByLayer,
      scansTotal: totalScansCount,
      counts: totalCounts,
      kevCount: totalCounts.kev,
      ignoredCount,
    },
    queue: scanQueue.getStatus(),
    recentScans,
    topCritical,
    serverHealth: allServers.map((s) => ({
      id: s.id,
      name: s.name,
      host: s.host,
      osName: s.osName,
      activeKernel: s.activeKernel,
      unusedKernels: s.unusedKernels,
      rebootRequired: s.rebootRequired,
      rebootRequiredPkgs: s.rebootRequiredPkgs,
      hostKeyMismatch: s.hostKeyMismatch,
      hostKeyFingerprint: s.hostKeyFingerprint,
      hostKeyMismatchFingerprint: s.hostKeyMismatchFingerprint,
      connectionStatus: s.connectionStatus,
      lastScannedAt: s.lastScannedAt,
      pinnedTargets: s.pinnedTargetCount,
      counts: s.counts,
    })),
  };
}

export function buildAnalyticsData(rangeDays: number): AnalyticsResponse {
  const safeDays = Math.min(90, Math.max(7, rangeDays));
  const cutoffIso = new Date(
    Date.now() - safeDays * 24 * 60 * 60 * 1000,
  ).toISOString();

  const serverRows = db
    .select({
      id: servers.id,
      name: servers.name,
      host: servers.host,
      osName: servers.osName,
    })
    .from(servers)
    .all();
  const targetRows = db
    .select({
      id: targets.id,
      serverId: targets.serverId,
      name: targets.name,
      type: targets.type,
    })
    .from(targets)
    .all();
  const serverMap = new Map(serverRows.map((s) => [s.id, s]));
  const targetMap = new Map(targetRows.map((t) => [t.id, t]));
  const ignores = listAllIgnoreRules();

  // Lightweight projection: only columns needed for aggregation
  const openVulns = db
    .select({
      serverId: vulnerabilities.serverId,
      targetId: vulnerabilities.targetId,
      layer: vulnerabilities.layer,
      cveId: vulnerabilities.cveId,
      pkgName: vulnerabilities.pkgName,
      severity: vulnerabilities.severity,
      isFixable: vulnerabilities.isFixable,
      isKev: vulnerabilities.isKev,
    })
    .from(vulnerabilities)
    .where(eq(vulnerabilities.status, 'open'))
    .all();

  const severityBreakdown = emptySeverityCounts();
  const layerMap = new Map<
    TargetLayer,
    {
      critical: number;
      high: number;
      medium: number;
      low: number;
      unknown: number;
      total: number;
    }
  >([
    ['os', { critical: 0, high: 0, medium: 0, low: 0, unknown: 0, total: 0 }],
    ['docker', { critical: 0, high: 0, medium: 0, low: 0, unknown: 0, total: 0 }],
    ['nodejs', { critical: 0, high: 0, medium: 0, low: 0, unknown: 0, total: 0 }],
  ]);

  const perServer = new Map<number, ReturnType<typeof emptySeverityCounts>>();
  const perTarget = new Map<number, ReturnType<typeof emptySeverityCounts>>();

  for (const v of openVulns) {
    if (ignores.length > 0 && matchIgnoreRule(v, ignores)) continue;

    addToCounts(severityBreakdown, v.severity, v.isFixable, v.isKev);

    const layer = (v.layer as TargetLayer) || 'os';
    const layerStats = layerMap.get(layer);
    const norm = normalizeSeverity(v.severity);
    if (layerStats) {
      if (norm === 'CRITICAL') layerStats.critical += 1;
      else if (norm === 'HIGH') layerStats.high += 1;
      else if (norm === 'MEDIUM') layerStats.medium += 1;
      else if (norm === 'LOW') layerStats.low += 1;
      else layerStats.unknown += 1;
      layerStats.total += 1;
    }

    let sCounts = perServer.get(v.serverId);
    if (!sCounts) {
      sCounts = emptySeverityCounts();
      perServer.set(v.serverId, sCounts);
    }
    addToCounts(sCounts, norm, v.isFixable, v.isKev);

    let tCounts = perTarget.get(v.targetId);
    if (!tCounts) {
      tCounts = emptySeverityCounts();
      perTarget.set(v.targetId, tCounts);
    }
    addToCounts(tCounts, norm, v.isFixable, v.isKev);
  }

  // Trend aggregated by day (latest snapshot per server per day, summed across fleet)
  const snapshotRows = db
    .select()
    .from(scanSnapshots)
    .where(gte(scanSnapshots.recordedAt, cutoffIso))
    .orderBy(scanSnapshots.recordedAt)
    .all();

  const byDayServer = new Map<string, Map<number, typeof scanSnapshots.$inferSelect>>();
  for (const snap of snapshotRows) {
    const dayKey = snap.recordedAt.slice(0, 10);
    let serverBucket = byDayServer.get(dayKey);
    if (!serverBucket) {
      serverBucket = new Map();
      byDayServer.set(dayKey, serverBucket);
    }
    serverBucket.set(snap.serverId, snap);
  }

  const trend = Array.from(byDayServer.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([date, serverBucket]) => {
      let critical = 0;
      let high = 0;
      let medium = 0;
      let low = 0;
      let fixable = 0;
      let total = 0;
      for (const snap of serverBucket.values()) {
        critical += snap.criticalCount;
        high += snap.highCount;
        medium += snap.mediumCount;
        low += snap.lowCount;
        fixable += snap.fixableCount;
        total += snap.totalOpen;
      }
      return { date, critical, high, medium, low, fixable, total };
    });

  const riskiestServers = serverRows
    .map((srv) => {
      const c = perServer.get(srv.id) ?? emptySeverityCounts();
      const riskScore = c.critical * 10 + c.high * 4 + c.medium * 2 + c.low;
      return {
        serverId: srv.id,
        serverName: srv.name,
        host: srv.host,
        osName: srv.osName ?? null,
        critical: c.critical,
        high: c.high,
        medium: c.medium,
        low: c.low,
        fixable: c.fixable,
        total: c.total,
        riskScore,
      };
    })
    .sort((a, b) => b.riskScore - a.riskScore)
    .slice(0, 10);

  const topVulnerableTargets = Array.from(perTarget.entries())
    .map(([targetId, c]) => {
      const tgt = targetMap.get(targetId);
      const srv = tgt ? serverMap.get(tgt.serverId) : null;
      return {
        targetId,
        targetName: tgt?.name ?? `Target #${targetId}`,
        serverName: srv?.name ?? 'Unknown server',
        layer: ((tgt?.type as TargetLayer) || 'os') as TargetLayer,
        critical: c.critical,
        high: c.high,
        medium: c.medium,
        low: c.low,
        fixable: c.fixable,
        total: c.total,
      };
    })
    .sort(
      (a, b) =>
        b.critical * 10 +
        b.high * 4 +
        b.total -
        (a.critical * 10 + a.high * 4 + a.total),
    )
    .slice(0, 10);

  const completedScans = countCompletedScans();

  return {
    rangeDays: safeDays,
    completedScans,
    severityBreakdown,
    layerBreakdown: Array.from(layerMap.entries()).map(([layer, stats]) => ({
      layer,
      ...stats,
    })),
    trend,
    riskiestServers,
    topVulnerableTargets,
  };
}
