import { desc, eq } from 'drizzle-orm';
import { Router } from 'express';
import type { ScanDetailDto } from '@shielddeck/shared';
import { db } from '../db/index.js';
import { scans, servers, targets } from '../db/schema.js';
import { HttpError } from '../middleware/error-handler.js';
import { toScanDto } from '../services/queries.js';
import { scanQueue } from '../services/scan-queue.js';

export const scansRouter = Router();

scansRouter.get('/', (req, res) => {
  const limit = Math.min(100, Math.max(1, Number(req.query.limit ?? 50)));
  const serverId = req.query.serverId ? Number(req.query.serverId) : null;

  const serverRows = db.select().from(servers).all();
  const targetRows = db.select().from(targets).all();
  const serverMap = new Map(serverRows.map((s) => [s.id, s.name]));
  const targetMap = new Map(targetRows.map((t) => [t.id, t.name]));

  const rows = serverId
    ? db
        .select()
        .from(scans)
        .where(eq(scans.serverId, serverId))
        .orderBy(desc(scans.createdAt))
        .limit(limit)
        .all()
    : db
        .select()
        .from(scans)
        .orderBy(desc(scans.createdAt))
        .limit(limit)
        .all();

  res.json({
    scans: rows.map((row) =>
      toScanDto(
        row,
        serverMap.get(row.serverId) ?? `Server #${row.serverId}`,
        row.targetId ? (targetMap.get(row.targetId) ?? null) : null,
      ),
    ),
    queue: scanQueue.getStatus(),
  });
});

scansRouter.get('/queue-status', (_req, res) => {
  res.json(scanQueue.getStatus());
});

scansRouter.post('/scan-all', (_req, res) => {
  const queued = scanQueue.enqueueScanAll('scan-all');
  res.status(202).json({
    scans: queued,
    queuedCount: queued.length,
    queue: scanQueue.getStatus(),
  });
});

scansRouter.get('/:id', (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const row = db.select().from(scans).where(eq(scans.id, id)).get();
    if (!row) {
      throw new HttpError(404, 'Scan not found');
    }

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

    const detail: ScanDetailDto = {
      ...toScanDto(
        row,
        server?.name ?? `Server #${row.serverId}`,
        target?.name ?? null,
      ),
      logsText: row.logsText,
    };
    res.json({ scan: detail });
  } catch (err) {
    next(err);
  }
});

scansRouter.post('/:id/cancel', (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const scan = scanQueue.cancelScan(id);
    res.json({ scan });
  } catch (err) {
    next(err);
  }
});

scansRouter.delete('/:id', (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const row = db.select().from(scans).where(eq(scans.id, id)).get();
    if (!row) {
      throw new HttpError(404, 'Scan not found');
    }
    if (row.status === 'running' || row.status === 'queued') {
      throw new HttpError(409, 'Cancel the active scan before deleting it');
    }
    db.delete(scans).where(eq(scans.id, id)).run();
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});
