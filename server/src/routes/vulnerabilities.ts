import { eq } from 'drizzle-orm';
import { Router } from 'express';
import { z } from 'zod';
import {
  SEVERITY_WEIGHT,
  normalizeSeverity,
  type SeverityLevel,
  type TargetLayer,
  type VulnerabilityDto,
  type VulnerabilityListResponse,
} from '@shielddeck/shared';
import { db } from '../db/index.js';
import {
  scans,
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

function parseRefs(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.filter((x): x is string => typeof x === 'string')
      : [];
  } catch {
    return [];
  }
}

vulnerabilitiesRouter.get('/', (req, res) => {
  const search = String(req.query.search ?? '')
    .trim()
    .toLowerCase();
  const serverIdParam = req.query.serverId ? Number(req.query.serverId) : null;
  const targetIdParam = req.query.targetId ? Number(req.query.targetId) : null;
  const layerParam = String(req.query.layer ?? 'all').toLowerCase();
  const severityParam = String(req.query.severity ?? 'all').toUpperCase();
  const fixableOnly = req.query.fixableOnly !== 'false';
  const showIgnored = req.query.showIgnored === 'true';
  const statusParam = String(req.query.status ?? 'open').toLowerCase();
  const sortBy = String(req.query.sortBy ?? 'severity');
  const page = Math.max(1, Number(req.query.page ?? 1));
  const pageSize = Math.min(200, Math.max(10, Number(req.query.pageSize ?? 50)));

  const serverRows = db.select().from(servers).all();
  const targetRows = db.select().from(targets).all();
  const serverMap = new Map(serverRows.map((s) => [s.id, s]));
  const targetMap = new Map(targetRows.map((t) => [t.id, t]));
  const ignores = listAllIgnoreRules();

  const rawRows =
    statusParam === 'all'
      ? db.select().from(vulnerabilities).all()
      : db
          .select()
          .from(vulnerabilities)
          .where(eq(vulnerabilities.status, statusParam === 'fixed' ? 'fixed' : 'open'))
          .all();

  const summary = emptySeverityCounts();
  const filtered: VulnerabilityDto[] = [];

  for (const row of rawRows) {
    if (serverIdParam && row.serverId !== serverIdParam) continue;
    if (targetIdParam && row.targetId !== targetIdParam) continue;
    if (layerParam !== 'all' && row.layer !== layerParam) continue;
    if (fixableOnly && !row.isFixable) continue;

    const ignore = matchIgnoreRule(row, ignores);
    if (!showIgnored && ignore) continue;

    const srv = serverMap.get(row.serverId);
    const tgt = targetMap.get(row.targetId);
    const serverName = srv?.name ?? `Server #${row.serverId}`;
    const targetName = tgt?.name ?? `Target #${row.targetId}`;

    if (search) {
      const hay = [
        row.cveId,
        row.pkgName,
        row.title ?? '',
        serverName,
        targetName,
        tgt?.identifier ?? '',
      ]
        .join(' ')
        .toLowerCase();
      if (!hay.includes(search)) continue;
    }

    const normSev = normalizeSeverity(row.severity);
    addToCounts(summary, normSev, row.isFixable);

    if (
      severityParam !== 'ALL' &&
      normSev !== (severityParam as SeverityLevel)
    ) {
      continue;
    }

    filtered.push({
      id: row.id,
      fingerprint: row.fingerprint,
      serverId: row.serverId,
      serverName,
      serverOsId: srv?.osId ?? null,
      targetId: row.targetId,
      targetName,
      targetIdentifier: tgt?.identifier ?? '',
      targetMetadata: parseTargetMetadata(tgt?.metadataJson ?? null),
      lastScanId: row.lastScanId ?? null,
      layer: row.layer as TargetLayer,
      cveId: row.cveId,
      pkgName: row.pkgName,
      pkgPath: row.pkgPath ?? null,
      installedVersion: row.installedVersion,
      fixedVersion: row.fixedVersion ?? null,
      isFixable: row.isFixable,
      severity: normSev,
      cvssScore: row.cvssScore ?? null,
      cvssVector: row.cvssVector ?? null,
      title: row.title ?? null,
      description: row.description ?? null,
      primaryUrl: row.primaryUrl ?? null,
      references: parseRefs(row.referencesJson),
      publishedDate: row.publishedDate ?? null,
      status: row.status === 'fixed' ? 'fixed' : 'open',
      firstSeenAt: row.firstSeenAt,
      lastSeenAt: row.lastSeenAt,
      fixedAt: row.fixedAt ?? null,
      ignore,
    });
  }

  filtered.sort((a, b) => {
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
    // Default: severity desc -> cvss desc -> package asc
    const weightDiff = SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity];
    if (weightDiff !== 0) return weightDiff;
    const scoreDiff = (b.cvssScore ?? -1) - (a.cvssScore ?? -1);
    if (scoreDiff !== 0) return scoreDiff;
    return a.pkgName.localeCompare(b.pkgName);
  });

  const total = filtered.length;
  const start = (page - 1) * pageSize;
  const items = filtered.slice(start, start + pageSize);

  const completedScans = db
    .select({ id: scans.id, status: scans.status })
    .from(scans)
    .all()
    .filter(
      (s) => s.status === 'completed' || s.status === 'completed_with_warnings',
    ).length;

  const response: VulnerabilityListResponse = {
    items,
    total,
    page,
    pageSize,
    summary,
    completedScans,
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
