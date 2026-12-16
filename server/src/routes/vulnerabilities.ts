import { and, eq, inArray, type SQL } from 'drizzle-orm';
import { Router } from 'express';
import { z } from 'zod';
import {
  SEVERITY_WEIGHT,
  normalizeSeverity,
  type SeverityLevel,
  type TargetLayer,
  type VulnerabilityDto,
  type VulnerabilityIgnoreDto,
  type VulnerabilityListResponse,
} from '@shielddeck/shared';
import { db, sqlite } from '../db/index.js';
import {
  servers,
  targets,
  vulnerabilities,
  vulnerabilityIgnores,
} from '../db/schema.js';
import { HttpError } from '../middleware/error-handler.js';
import {
  addToCounts,
  emptySeverityCounts,
  listAllIgnoreRules,
  matchIgnoreRule,
  parseAffectedPackages,
  parseStringArray,
  parseTargetMetadata,
} from '../services/queries.js';

export const vulnerabilitiesRouter = Router();

const createIgnoreSchema = z.object({
  cveId: z.string().trim().min(1, 'CVE ID is required'),
  pkgName: z.string().trim().optional().nullable(),
  serverId: z.coerce.number().int().positive().optional().nullable(),
  targetId: z.coerce.number().int().positive().optional().nullable(),
  status: z.enum(['ignored', 'acknowledged']).default('ignored'),
  reason: z.string().trim().min(3, 'Please provide a brief reason').max(500),
});

function countCompletedScans(): number {
  const row = sqlite
    .prepare(
      "SELECT COUNT(*) AS cnt FROM scans WHERE status IN ('completed', 'completed_with_warnings')",
    )
    .get() as { cnt: number } | undefined;
  return row?.cnt ?? 0;
}

vulnerabilitiesRouter.get('/', (req, res) => {
  const search = String(req.query.search ?? '')
    .trim()
    .toLowerCase();
  const serverIdParam = req.query.serverId ? Number(req.query.serverId) : null;
  const targetIdParam = req.query.targetId ? Number(req.query.targetId) : null;
  const layerParam = String(req.query.layer ?? 'all').toLowerCase();
  const severityParam = String(req.query.severity ?? 'all').toUpperCase();
  const statusParam = String(req.query.status ?? 'open').toLowerCase();
  const ignoredOnly =
    req.query.ignoredOnly === 'true' ||
    req.query.showIgnored === 'true' ||
    statusParam === 'ignored';
  const fixableOnly = ignoredOnly ? false : req.query.fixableOnly !== 'false';
  const kevOnly = req.query.kevOnly === 'true';
  const sortBy = String(req.query.sortBy ?? 'severity');
  const page = Math.max(1, Number(req.query.page ?? 1));
  const pageSize = Math.min(200, Math.max(10, Number(req.query.pageSize ?? 50)));

  const serverRows = db
    .select({
      id: servers.id,
      name: servers.name,
      osId: servers.osId,
    })
    .from(servers)
    .all();
  const targetRows = db
    .select({
      id: targets.id,
      name: targets.name,
      identifier: targets.identifier,
      metadataJson: targets.metadataJson,
      composeWorkDir: targets.composeWorkDir,
      composeService: targets.composeService,
      updateAvailable: targets.updateAvailable,
      localDigest: targets.localDigest,
      remoteDigest: targets.remoteDigest,
    })
    .from(targets)
    .all();
  const serverMap = new Map(serverRows.map((s) => [s.id, s]));
  const targetMap = new Map(targetRows.map((t) => [t.id, t]));
  const ignores = listAllIgnoreRules();

  // Push indexed predicates directly into SQLite
  const conditions: SQL[] = [];
  if (statusParam !== 'all') {
    conditions.push(
      eq(vulnerabilities.status, statusParam === 'fixed' ? 'fixed' : 'open'),
    );
  }
  if (serverIdParam && Number.isFinite(serverIdParam)) {
    conditions.push(eq(vulnerabilities.serverId, serverIdParam));
  }
  if (targetIdParam && Number.isFinite(targetIdParam)) {
    conditions.push(eq(vulnerabilities.targetId, targetIdParam));
  }
  if (layerParam !== 'all') {
    conditions.push(eq(vulnerabilities.layer, layerParam));
  }
  if (kevOnly) {
    conditions.push(eq(vulnerabilities.isKev, true));
  }
  // When not in ignoredOnly mode and there are no ignore rules at all, push fixableOnly to SQLite
  const pushedFixableToSql = fixableOnly && ignores.length === 0;
  if (pushedFixableToSql) {
    conditions.push(eq(vulnerabilities.isFixable, true));
  }

  // Lightweight projection: never load large description/references blobs before pagination
  const baseQuery = db
    .select({
      id: vulnerabilities.id,
      serverId: vulnerabilities.serverId,
      targetId: vulnerabilities.targetId,
      cveId: vulnerabilities.cveId,
      pkgName: vulnerabilities.pkgName,
      affectedPackagesJson: vulnerabilities.affectedPackagesJson,
      title: vulnerabilities.title,
      severity: vulnerabilities.severity,
      isFixable: vulnerabilities.isFixable,
      isKev: vulnerabilities.isKev,
      cvssScore: vulnerabilities.cvssScore,
      firstSeenAt: vulnerabilities.firstSeenAt,
    })
    .from(vulnerabilities);

  const rawRows =
    conditions.length > 0
      ? baseQuery.where(and(...conditions)).all()
      : baseQuery.all();

  const summary = emptySeverityCounts();
  let ignoredCount = 0;
  const matched: Array<{
    id: number;
    cveId: string;
    pkgName: string;
    severity: SeverityLevel;
    isKev: boolean;
    cvssScore: number | null;
    firstSeenAt: string;
    ignore: VulnerabilityIgnoreDto | null;
  }> = [];

  for (const row of rawRows) {
    if (search) {
      const srv = serverMap.get(row.serverId);
      const tgt = targetMap.get(row.targetId);
      const hay = [
        row.cveId,
        row.pkgName,
        row.affectedPackagesJson,
        row.title ?? '',
        srv?.name ?? '',
        tgt?.name ?? '',
        tgt?.identifier ?? '',
      ]
        .join(' ')
        .toLowerCase();
      if (!hay.includes(search)) continue;
    }

    const ignore = ignores.length > 0 ? matchIgnoreRule(row, ignores) : null;
    if (ignore) {
      ignoredCount += 1;
    }

    if (ignoredOnly) {
      if (!ignore) continue;
    } else {
      if (ignore) continue;
      if (fixableOnly && !pushedFixableToSql && !row.isFixable) continue;
    }

    const normSev = normalizeSeverity(row.severity);
    addToCounts(summary, normSev, row.isFixable, row.isKev);

    if (
      severityParam !== 'ALL' &&
      normSev !== (severityParam as SeverityLevel)
    ) {
      continue;
    }

    matched.push({
      id: row.id,
      cveId: row.cveId,
      pkgName: row.pkgName,
      severity: normSev,
      isKev: row.isKev,
      cvssScore: row.cvssScore ?? null,
      firstSeenAt: row.firstSeenAt,
      ignore,
    });
  }

  matched.sort((a, b) => {
    if (sortBy === 'cvss') {
      return (b.cvssScore ?? -1) - (a.cvssScore ?? -1);
    }
    if (sortBy === 'newest') {
      return b.firstSeenAt.localeCompare(a.firstSeenAt);
    }
    if (sortBy === 'package') {
      return a.pkgName.localeCompare(b.pkgName);
    }
    if (sortBy === 'cve') {
      return b.cveId.localeCompare(a.cveId);
    }
    // Default (severity): CISA KEV first -> severity desc -> cvss desc -> package asc
    if (a.isKev !== b.isKev) return a.isKev ? -1 : 1;
    const weightDiff = SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity];
    if (weightDiff !== 0) return weightDiff;
    const scoreDiff = (b.cvssScore ?? -1) - (a.cvssScore ?? -1);
    if (scoreDiff !== 0) return scoreDiff;
    return a.pkgName.localeCompare(b.pkgName);
  });

  const total = matched.length;
  const start = (page - 1) * pageSize;
  const pageSlice = matched.slice(start, start + pageSize);
  const pageIds = pageSlice.map((m) => m.id);
  const pageMeta = new Map(pageSlice.map((m, idx) => [m.id, { idx, ignore: m.ignore }]));

  // Hydrate full DTOs ONLY for the current page (max 200 rows)
  const items: VulnerabilityDto[] =
    pageIds.length === 0
      ? []
      : db
          .select()
          .from(vulnerabilities)
          .where(inArray(vulnerabilities.id, pageIds))
          .all()
          .sort(
            (a, b) =>
              (pageMeta.get(a.id)?.idx ?? 0) - (pageMeta.get(b.id)?.idx ?? 0),
          )
          .map((row) => {
            const srv = serverMap.get(row.serverId);
            const tgt = targetMap.get(row.targetId);
            const affectedPackages = parseAffectedPackages(
              row.affectedPackagesJson,
              {
                pkgName: row.pkgName,
                installedVersion: row.installedVersion,
                fixedVersion: row.fixedVersion ?? null,
                pkgPath: row.pkgPath ?? null,
              },
            );
            return {
              id: row.id,
              fingerprint: row.fingerprint,
              serverId: row.serverId,
              serverName: srv?.name ?? `Server #${row.serverId}`,
              serverOsId: srv?.osId ?? null,
              targetId: row.targetId,
              targetName: tgt?.name ?? `Target #${row.targetId}`,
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
              lastScanId: row.lastScanId ?? null,
              layer: row.layer as TargetLayer,
              cveId: row.cveId,
              pkgName: row.pkgName,
              pkgPath: row.pkgPath ?? null,
              installedVersion: row.installedVersion,
              fixedVersion: row.fixedVersion ?? null,
              affectedPackages,
              isFixable: row.isFixable,
              isKev: row.isKev,
              kevDueDate: row.kevDueDate ?? null,
              knownRansomware: row.knownRansomware,
              severity: normalizeSeverity(row.severity),
              cvssScore: row.cvssScore ?? null,
              cvssVector: row.cvssVector ?? null,
              title: row.title ?? null,
              description: row.description ?? null,
              primaryUrl: row.primaryUrl ?? null,
              references: parseStringArray(row.referencesJson),
              publishedDate: row.publishedDate ?? null,
              status: row.status === 'fixed' ? 'fixed' : 'open',
              firstSeenAt: row.firstSeenAt,
              lastSeenAt: row.lastSeenAt,
              fixedAt: row.fixedAt ?? null,
              ignore: pageMeta.get(row.id)?.ignore ?? null,
            };
          });

  const response: VulnerabilityListResponse = {
    items,
    total,
    page,
    pageSize,
    summary,
    ignoredCount,
    completedScans: countCompletedScans(),
  };
  res.json(response);
});

vulnerabilitiesRouter.get('/ignores', (_req, res) => {
  res.json({ ignores: listAllIgnoreRules() });
});

vulnerabilitiesRouter.post('/ignore', (req, res, next) => {
  try {
    const parsed = createIgnoreSchema.parse(req.body);
    const now = new Date().toISOString();

    const inserted = db
      .insert(vulnerabilityIgnores)
      .values({
        cveId: parsed.cveId,
        pkgName: parsed.pkgName || null,
        serverId: parsed.serverId ?? null,
        targetId: parsed.targetId ?? null,
        status: parsed.status,
        reason: parsed.reason,
        createdBy: req.user?.username ?? 'admin',
        createdAt: now,
      })
      .returning()
      .get();

    res.status(201).json({ ignore: inserted });
  } catch (err) {
    next(err);
  }
});

vulnerabilitiesRouter.delete('/ignore/:id', (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existing = db
      .select()
      .from(vulnerabilityIgnores)
      .where(eq(vulnerabilityIgnores.id, id))
      .get();
    if (!existing) {
      throw new HttpError(404, 'Ignore rule not found');
    }
    db.delete(vulnerabilityIgnores)
      .where(eq(vulnerabilityIgnores.id, id))
      .run();
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});
