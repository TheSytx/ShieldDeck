import { asc, eq } from 'drizzle-orm';
import { Router } from 'express';
import { z } from 'zod';
import { db } from '../db/index.js';
import { registryCredentials } from '../db/schema.js';
import { decryptSecret, encryptSecret } from '../lib/crypto.js';
import { HttpError } from '../middleware/error-handler.js';
import {
  normalizeRegistryHost,
  testRegistryAuth,
  toRegistryDto,
} from '../services/registry-credentials.js';

export const registriesRouter = Router();

const createRegistrySchema = z.object({
  name: z.string().trim().min(1, 'Name is required').max(80),
  registry: z.string().trim().min(1, 'Registry host is required').max(255),
  username: z.string().trim().min(1, 'Username is required').max(120),
  secret: z.string().min(1, 'Access token or password is required').max(2048),
});

const updateRegistrySchema = z.object({
  name: z.string().trim().min(1).max(80).optional(),
  registry: z.string().trim().min(1).max(255).optional(),
  username: z.string().trim().min(1).max(120).optional(),
  secret: z.string().max(2048).optional(),
});

const testRegistrySchema = z.object({
  id: z.coerce.number().int().positive().optional(),
  registry: z.string().trim().min(1, 'Registry host is required').max(255),
  username: z.string().trim().min(1, 'Username is required').max(120),
  secret: z.string().max(2048).optional(),
});

registriesRouter.get('/', (_req, res) => {
  const rows = db
    .select()
    .from(registryCredentials)
    .orderBy(asc(registryCredentials.registry))
    .all();
  res.json({ registries: rows.map(toRegistryDto) });
});

registriesRouter.post('/', (req, res, next) => {
  try {
    const parsed = createRegistrySchema.parse(req.body);
    const normalizedRegistry = normalizeRegistryHost(parsed.registry);

    const duplicate = db
      .select({ id: registryCredentials.id })
      .from(registryCredentials)
      .where(eq(registryCredentials.registry, normalizedRegistry))
      .get();
    if (duplicate) {
      throw new HttpError(
        409,
        `Credentials for registry "${normalizedRegistry}" already exist. Edit the existing entry instead.`,
      );
    }

    const now = new Date().toISOString();
    const inserted = db
      .insert(registryCredentials)
      .values({
        name: parsed.name,
        registry: normalizedRegistry,
        username: parsed.username,
        secretEncrypted: encryptSecret(parsed.secret),
        createdAt: now,
        updatedAt: now,
      })
      .returning()
      .get();

    res.status(201).json({ registry: toRegistryDto(inserted) });
  } catch (err) {
    next(err);
  }
});

registriesRouter.patch('/:id', (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existing = db
      .select()
      .from(registryCredentials)
      .where(eq(registryCredentials.id, id))
      .get();
    if (!existing) {
      throw new HttpError(404, 'Registry credential not found');
    }

    const parsed = updateRegistrySchema.parse(req.body);
    const nextRegistry = parsed.registry
      ? normalizeRegistryHost(parsed.registry)
      : existing.registry;

    if (nextRegistry !== existing.registry) {
      const duplicate = db
        .select({ id: registryCredentials.id })
        .from(registryCredentials)
        .where(eq(registryCredentials.registry, nextRegistry))
        .get();
      if (duplicate && duplicate.id !== id) {
        throw new HttpError(
          409,
          `Another credential already exists for registry "${nextRegistry}".`,
        );
      }
    }

    const now = new Date().toISOString();
    const updateValues: Partial<typeof registryCredentials.$inferInsert> = {
      name: parsed.name ?? existing.name,
      registry: nextRegistry,
      username: parsed.username ?? existing.username,
      updatedAt: now,
    };

    if (parsed.secret && parsed.secret.trim().length > 0) {
      updateValues.secretEncrypted = encryptSecret(parsed.secret);
    }

    const updated = db
      .update(registryCredentials)
      .set(updateValues)
      .where(eq(registryCredentials.id, id))
      .returning()
      .get();

    res.json({ registry: toRegistryDto(updated) });
  } catch (err) {
    next(err);
  }
});

registriesRouter.delete('/:id', (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existing = db
      .select({ id: registryCredentials.id })
      .from(registryCredentials)
      .where(eq(registryCredentials.id, id))
      .get();
    if (!existing) {
      throw new HttpError(404, 'Registry credential not found');
    }

    db.delete(registryCredentials)
      .where(eq(registryCredentials.id, id))
      .run();
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

registriesRouter.post('/test', async (req, res, next) => {
  try {
    const parsed = testRegistrySchema.parse(req.body);
    let secret = parsed.secret?.trim() ?? '';

    if (!secret && parsed.id) {
      const stored = db
        .select()
        .from(registryCredentials)
        .where(eq(registryCredentials.id, parsed.id))
        .get();
      if (stored) {
        secret = decryptSecret(stored.secretEncrypted);
      }
    }

    if (!secret) {
      throw new HttpError(400, 'Access token or password is required to test');
    }

    const result = await testRegistryAuth({
      registry: parsed.registry,
      username: parsed.username,
      secret,
    });
    res.json(result);
  } catch (err) {
    next(err);
  }
});

registriesRouter.post('/:id/test', async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const stored = db
      .select()
      .from(registryCredentials)
      .where(eq(registryCredentials.id, id))
      .get();
    if (!stored) {
      throw new HttpError(404, 'Registry credential not found');
    }

    const result = await testRegistryAuth({
      registry: stored.registry,
      username: stored.username,
      secret: decryptSecret(stored.secretEncrypted),
    });
    res.json(result);
  } catch (err) {
    next(err);
  }
});
