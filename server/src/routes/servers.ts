import { eq } from 'drizzle-orm';
import { Router } from 'express';
import { z } from 'zod';
import { db } from '../db/index.js';
import { servers } from '../db/schema.js';
import { encryptSecret } from '../lib/crypto.js';
import { HttpError } from '../middleware/error-handler.js';
import { discoverServerTargets } from '../services/discovery.js';
import {
  persistVerifiedHostKey,
  recordHostKeyMismatchAndAlert,
} from '../services/host-key.js';
import { listServersWithStats, listTargetsWithStats } from '../services/queries.js';
import { scanQueue } from '../services/scan-queue.js';
import { scheduleManager } from '../services/scheduler.js';
import {
  HostKeyMismatchError,
  buildSshConfigFromEncrypted,
  testSshConnection,
} from '../services/ssh-client.js';

export const serversRouter = Router();

const testConnectionSchema = z.object({
  host: z.string().trim().min(1, 'Host is required'),
  port: z.coerce.number().int().min(1).max(65535).default(22),
  username: z.string().trim().min(1, 'Username is required'),
  authType: z.enum(['key', 'password']),
  credential: z.string().min(1, 'SSH key or password is required'),
  passphrase: z.string().optional().nullable(),
});

const createServerSchema = z.object({
  name: z.string().trim().min(1, 'Server name is required').max(64),
  host: z.string().trim().min(1, 'Host / IP is required').max(255),
  port: z.coerce.number().int().min(1).max(65535).default(22),
  username: z.string().trim().min(1, 'SSH username is required').max(64),
  authType: z.enum(['key', 'password']),
  credential: z.string().min(1, 'SSH key or password is required'),
  passphrase: z.string().optional().nullable(),
  scanRoots: z
    .string()
    .trim()
    .default('/srv,/opt,/home,/root,/var/www'),
  scheduleEnabled: z.boolean().default(false),
  scheduleCron: z.string().trim().optional().nullable(),
  hostKeyFingerprint: z.string().trim().max(128).optional().nullable(),
  hostKeyAlgorithm: z.string().trim().max(64).optional().nullable(),
});

const updateServerSchema = z.object({
  name: z.string().trim().min(1).max(64).optional(),
  host: z.string().trim().min(1).max(255).optional(),
  port: z.coerce.number().int().min(1).max(65535).optional(),
  username: z.string().trim().min(1).max(64).optional(),
  authType: z.enum(['key', 'password']).optional(),
  credential: z.string().optional(),
  passphrase: z.string().optional().nullable(),
  scanRoots: z.string().trim().optional(),
  scheduleEnabled: z.boolean().optional(),
  scheduleCron: z.string().trim().optional().nullable(),
  hostKeyFingerprint: z.string().trim().max(128).optional().nullable(),
  hostKeyAlgorithm: z.string().trim().max(64).optional().nullable(),
});

const trustHostKeySchema = z.object({
  fingerprint: z.string().trim().min(8).max(128).optional(),
  algorithm: z.string().trim().max(64).optional().nullable(),
});

serversRouter.get('/', (_req, res) => {
  res.json({ servers: listServersWithStats() });
});

serversRouter.post('/test-connection', async (req, res, next) => {
  try {
    const parsed = testConnectionSchema.parse(req.body);
    const result = await testSshConnection({
      host: parsed.host,
      port: parsed.port,
      username: parsed.username,
      authType: parsed.authType,
      credential: parsed.credential,
      passphrase: parsed.passphrase || null,
    });
    res.json(result);
  } catch (err) {
    next(err);
  }
});

serversRouter.post('/', (req, res, next) => {
  try {
    const parsed = createServerSchema.parse(req.body);
    if (parsed.scheduleEnabled && parsed.scheduleCron) {
      if (!scheduleManager.validateCron(parsed.scheduleCron)) {
        throw new HttpError(400, 'Invalid cron expression for server schedule');
      }
    }

    const now = new Date().toISOString();
    const inserted = db
      .insert(servers)
      .values({
        name: parsed.name,
        host: parsed.host,
        port: parsed.port,
        username: parsed.username,
        authType: parsed.authType,
        encryptedCredential: encryptSecret(parsed.credential),
        encryptedPassphrase: parsed.passphrase
          ? encryptSecret(parsed.passphrase)
          : null,
        scanRoots: parsed.scanRoots || '/srv,/opt,/home,/root,/var/www',
        scheduleEnabled: parsed.scheduleEnabled,
        scheduleCron: parsed.scheduleCron || null,
        hostKeyFingerprint: parsed.hostKeyFingerprint || null,
        hostKeyAlgorithm: parsed.hostKeyAlgorithm || null,
        hostKeyVerifiedAt: parsed.hostKeyFingerprint ? now : null,
        hostKeyMismatch: false,
        hostKeyMismatchFingerprint: null,
        connectionStatus: 'unknown',
        createdAt: now,
        updatedAt: now,
      })
      .returning({ id: servers.id })
      .get();

    scheduleManager.reload();
    const server = listServersWithStats().find((s) => s.id === inserted.id);
    res.status(201).json({ server });
  } catch (err) {
    next(err);
  }
});

serversRouter.put('/:id', (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existing = db.select().from(servers).where(eq(servers.id, id)).get();
    if (!existing) {
      throw new HttpError(404, 'Server not found');
    }

    const parsed = updateServerSchema.parse(req.body);
    const nextScheduleEnabled =
      parsed.scheduleEnabled ?? existing.scheduleEnabled;
    const nextScheduleCron =
      parsed.scheduleCron !== undefined
        ? parsed.scheduleCron || null
        : existing.scheduleCron;

    if (nextScheduleEnabled && nextScheduleCron) {
      if (!scheduleManager.validateCron(nextScheduleCron)) {
        throw new HttpError(400, 'Invalid cron expression for server schedule');
      }
    }

    const now = new Date().toISOString();
    const updateValues: Partial<typeof servers.$inferInsert> = {
      name: parsed.name ?? existing.name,
      host: parsed.host ?? existing.host,
      port: parsed.port ?? existing.port,
      username: parsed.username ?? existing.username,
      authType: parsed.authType ?? existing.authType,
      scanRoots: parsed.scanRoots ?? existing.scanRoots,
      scheduleEnabled: nextScheduleEnabled,
      scheduleCron: nextScheduleCron,
      updatedAt: now,
    };

    if (parsed.credential && parsed.credential.trim().length > 0) {
      updateValues.encryptedCredential = encryptSecret(parsed.credential);
    }
    if (parsed.passphrase !== undefined) {
      updateValues.encryptedPassphrase = parsed.passphrase
        ? encryptSecret(parsed.passphrase)
        : null;
    }

    const hostOrPortChanged =
      (parsed.host !== undefined && parsed.host !== existing.host) ||
      (parsed.port !== undefined && parsed.port !== existing.port);

    if (parsed.hostKeyFingerprint) {
      updateValues.hostKeyFingerprint = parsed.hostKeyFingerprint;
      updateValues.hostKeyAlgorithm =
        parsed.hostKeyAlgorithm ?? existing.hostKeyAlgorithm;
      updateValues.hostKeyVerifiedAt = now;
      updateValues.hostKeyMismatch = false;
      updateValues.hostKeyMismatchFingerprint = null;
    } else if (hostOrPortChanged) {
      // Clear stale pinned key when host or port changes without a fresh test
      updateValues.hostKeyFingerprint = null;
      updateValues.hostKeyAlgorithm = null;
      updateValues.hostKeyVerifiedAt = null;
      updateValues.hostKeyMismatch = false;
      updateValues.hostKeyMismatchFingerprint = null;
    }

    db.update(servers).set(updateValues).where(eq(servers.id, id)).run();
    scheduleManager.reload();

    const updated = listServersWithStats().find((s) => s.id === id);
    res.json({ server: updated });
  } catch (err) {
    next(err);
  }
});

serversRouter.delete('/:id', (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existing = db.select().from(servers).where(eq(servers.id, id)).get();
    if (!existing) {
      throw new HttpError(404, 'Server not found');
    }
    db.delete(servers).where(eq(servers.id, id)).run();
    scheduleManager.reload();
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

serversRouter.post('/:id/test-connection', async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existing = db.select().from(servers).where(eq(servers.id, id)).get();
    if (!existing) {
      throw new HttpError(404, 'Server not found');
    }

    const result = await testSshConnection(buildSshConfigFromEncrypted(existing));
    const now = new Date().toISOString();

    if (result.hostKeyMismatch && result.hostKeyFingerprint && existing.hostKeyFingerprint) {
      await recordHostKeyMismatchAndAlert(
        existing,
        new HostKeyMismatchError(
          existing.hostKeyFingerprint,
          result.hostKeyFingerprint,
          result.hostKeyAlgorithm ?? 'unknown',
        ),
        'test',
      );
      db.update(servers)
        .set({ lastTestedAt: now, updatedAt: now })
        .where(eq(servers.id, id))
        .run();
      res.json(result);
      return;
    }

    db.update(servers)
      .set({
        connectionStatus: result.ok ? 'online' : 'offline',
        osName: result.ok ? (result.osName ?? existing.osName) : existing.osName,
        osId: result.ok ? (result.osId ?? existing.osId) : existing.osId,
        osVersion: result.ok
          ? (result.osVersion ?? existing.osVersion)
          : existing.osVersion,
        dockerAvailable: result.ok
          ? result.dockerAvailable
          : existing.dockerAvailable,
        rebootRequired: result.ok
          ? result.rebootRequired
          : existing.rebootRequired,
        rebootRequiredPkgsJson: result.ok
          ? JSON.stringify(result.rebootRequiredPkgs)
          : existing.rebootRequiredPkgsJson,
        lastError: result.ok ? null : result.message,
        lastTestedAt: now,
        updatedAt: now,
      })
      .where(eq(servers.id, id))
      .run();

    if (result.ok && result.hostKeyFingerprint) {
      persistVerifiedHostKey(id, existing, {
        fingerprint: result.hostKeyFingerprint,
        algorithm: result.hostKeyAlgorithm ?? 'unknown',
      });
    }

    res.json(result);
  } catch (err) {
    next(err);
  }
});

serversRouter.post('/:id/trust-host-key', (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existing = db.select().from(servers).where(eq(servers.id, id)).get();
    if (!existing) {
      throw new HttpError(404, 'Server not found');
    }

    const parsed = trustHostKeySchema.parse(req.body ?? {});
    const nextFingerprint =
      parsed.fingerprint || existing.hostKeyMismatchFingerprint;

    if (!nextFingerprint) {
      throw new HttpError(
        400,
        'No pending host key fingerprint available to trust',
      );
    }

    const now = new Date().toISOString();
    db.update(servers)
      .set({
        hostKeyFingerprint: nextFingerprint,
        hostKeyAlgorithm: parsed.algorithm ?? existing.hostKeyAlgorithm,
        hostKeyVerifiedAt: now,
        hostKeyMismatch: false,
        hostKeyMismatchFingerprint: null,
        lastError: null,
        updatedAt: now,
      })
      .where(eq(servers.id, id))
      .run();

    const updated = listServersWithStats().find((s) => s.id === id);
    res.json({ server: updated });
  } catch (err) {
    next(err);
  }
});

serversRouter.post('/:id/discover', async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existing = db.select().from(servers).where(eq(servers.id, id)).get();
    if (!existing) {
      throw new HttpError(404, 'Server not found');
    }

    const result = await discoverServerTargets(id, listTargetsWithStats);
    res.json(result);
  } catch (err) {
    next(err);
  }
});

serversRouter.post('/:id/scan', (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existing = db.select().from(servers).where(eq(servers.id, id)).get();
    if (!existing) {
      throw new HttpError(404, 'Server not found');
    }

    const scan = scanQueue.enqueueServerScan(id, 'manual');
    res.status(202).json({ scan });
  } catch (err) {
    next(err);
  }
});
