import { eq } from 'drizzle-orm';
import { Router } from 'express';
import { z } from 'zod';
import { db } from '../db/index.js';
import { servers, targets } from '../db/schema.js';
import { HttpError } from '../middleware/error-handler.js';
import { checkDockerTargetUpdates } from '../services/docker-update-checker.js';
import { listTargetsWithStats } from '../services/queries.js';
import { scanQueue } from '../services/scan-queue.js';

export const targetsRouter = Router();

const createManualTargetSchema = z.object({
  serverId: z.coerce.number().int().positive(),
  type: z.enum(['docker', 'nodejs']),
  name: z.string().trim().min(1).max(120).optional(),
  identifier: z.string().trim().min(1, 'Image reference or project path is required'),
  lockfile: z.enum(['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock']).optional(),
  pinned: z.boolean().default(true),
});

targetsRouter.get('/', (req, res) => {
  const serverIdParam = req.query.serverId ? Number(req.query.serverId) : undefined;
  const serverId =
    serverIdParam && Number.isFinite(serverIdParam) ? serverIdParam : undefined;
  res.json({ targets: listTargetsWithStats(serverId) });
});

targetsRouter.post('/check-updates', async (req, res, next) => {
  try {
    const rawServerId = req.body?.serverId ?? req.query.serverId;
    const serverId =
      rawServerId !== undefined && rawServerId !== null && rawServerId !== ''
        ? Number(rawServerId)
        : undefined;
    const validServerId =
      serverId !== undefined && Number.isFinite(serverId) ? serverId : undefined;

    const summary = await checkDockerTargetUpdates({
      serverId: validServerId,
      refreshInspectOverSsh: true,
      forceRefresh: true,
    });
    res.json({
      summary,
      targets: listTargetsWithStats(validServerId),
    });
  } catch (err) {
    next(err);
  }
});

targetsRouter.post('/', (req, res, next) => {
  try {
    const parsed = createManualTargetSchema.parse(req.body);
    const server = db
      .select()
      .from(servers)
      .where(eq(servers.id, parsed.serverId))
      .get();

    if (!server) {
      throw new HttpError(404, 'Server not found');
    }

    if (parsed.type === 'nodejs' && !parsed.identifier.startsWith('/')) {
      throw new HttpError(
        400,
        'Node.js project path must be an absolute path on the remote server',
      );
    }

    const now = new Date().toISOString();
    const metadata =
      parsed.type === 'docker'
        ? { image: parsed.identifier }
        : {
            lockfile: parsed.lockfile,
            projectName: parsed.identifier.split('/').filter(Boolean).pop() ?? parsed.identifier,
          };

    const targetName =
      parsed.name?.trim() ||
      (parsed.type === 'docker'
        ? parsed.identifier
        : `${metadata.projectName} (${parsed.identifier})`);

    const inserted = db
      .insert(targets)
      .values({
        serverId: parsed.serverId,
        type: parsed.type,
        name: targetName,
        identifier: parsed.identifier,
        metadataJson: JSON.stringify(metadata),
        pinned: parsed.pinned,
        manual: true,
        createdAt: now,
        updatedAt: now,
      })
      .returning({ id: targets.id })
      .get();

    const created = listTargetsWithStats(parsed.serverId).find(
      (t) => t.id === inserted.id,
    );
    res.status(201).json({ target: created });
  } catch (err) {
    next(err);
  }
});

targetsRouter.patch('/:id/toggle-pin', (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existing = db.select().from(targets).where(eq(targets.id, id)).get();
    if (!existing) {
      throw new HttpError(404, 'Target not found');
    }

    const nextPinned =
      typeof req.body?.pinned === 'boolean' ? req.body.pinned : !existing.pinned;

    db.update(targets)
      .set({ pinned: nextPinned, updatedAt: new Date().toISOString() })
      .where(eq(targets.id, id))
      .run();

    const updated = listTargetsWithStats(existing.serverId).find(
      (t) => t.id === id,
    );
    res.json({ target: updated });
  } catch (err) {
    next(err);
  }
});

targetsRouter.post('/:id/scan', (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existing = db.select().from(targets).where(eq(targets.id, id)).get();
    if (!existing) {
      throw new HttpError(404, 'Target not found');
    }

    const scan = scanQueue.enqueueServerScan(
      existing.serverId,
      'manual',
      existing.id,
    );
    res.status(202).json({ scan });
  } catch (err) {
    next(err);
  }
});

targetsRouter.delete('/:id', (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existing = db.select().from(targets).where(eq(targets.id, id)).get();
    if (!existing) {
      throw new HttpError(404, 'Target not found');
    }
    db.delete(targets).where(eq(targets.id, id)).run();
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});
