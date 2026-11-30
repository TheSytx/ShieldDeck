import bcrypt from 'bcryptjs';
import { eq } from 'drizzle-orm';
import { Router } from 'express';
import { z } from 'zod';
import type { AuthStatusResponse } from '@shielddeck/shared';
import { db } from '../db/index.js';
import { users } from '../db/schema.js';
import {
  clearSession,
  createSession,
  hasAdminUser,
  requireAuth,
  resolveSessionUser,
} from '../middleware/auth.js';
import { HttpError } from '../middleware/error-handler.js';

export const authRouter = Router();

const credentialsSchema = z.object({
  username: z
    .string()
    .trim()
    .min(3, 'Username must be at least 3 characters')
    .max(64)
    .regex(/^[a-zA-Z0-9._-]+$/, 'Username can only contain letters, numbers, ., _, -'),
  password: z
    .string()
    .min(8, 'Password must be at least 8 characters')
    .max(128),
});

const loginSchema = z.object({
  username: z.string().trim().min(1),
  password: z.string().min(1),
});

const changePasswordSchema = z.object({
  currentPassword: z.string().min(1),
  newPassword: z
    .string()
    .min(8, 'New password must be at least 8 characters')
    .max(128),
});

authRouter.get('/status', (req, res) => {
  const needsSetup = !hasAdminUser();
  const user = needsSetup ? null : resolveSessionUser(req);
  const payload: AuthStatusResponse = {
    needsSetup,
    authenticated: Boolean(user),
    user,
  };
  res.json(payload);
});

authRouter.post('/setup', async (req, res, next) => {
  try {
    if (hasAdminUser()) {
      throw new HttpError(409, 'Admin account has already been configured');
    }

    const parsed = credentialsSchema.parse(req.body);
    const passwordHash = await bcrypt.hash(parsed.password, 12);
    const now = new Date().toISOString();

    const created = db
      .insert(users)
      .values({
        username: parsed.username,
        passwordHash,
        createdAt: now,
      })
      .returning({ id: users.id, username: users.username })
      .get();

    createSession(created.id, res);
    res.status(201).json({
      user: created,
      authenticated: true,
      needsSetup: false,
    });
  } catch (err) {
    next(err);
  }
});

authRouter.post('/login', async (req, res, next) => {
  try {
    if (!hasAdminUser()) {
      throw new HttpError(400, 'Initial setup has not been completed');
    }
    const parsed = loginSchema.parse(req.body);
    const user = db
      .select()
      .from(users)
      .where(eq(users.username, parsed.username))
      .get();

    if (!user) {
      throw new HttpError(401, 'Invalid username or password');
    }

    const valid = await bcrypt.compare(parsed.password, user.passwordHash);
    if (!valid) {
      throw new HttpError(401, 'Invalid username or password');
    }

    createSession(user.id, res);
    res.json({
      user: { id: user.id, username: user.username },
      authenticated: true,
    });
  } catch (err) {
    next(err);
  }
});

authRouter.post('/logout', (req, res) => {
  clearSession(req, res);
  res.json({ ok: true });
});

authRouter.post('/change-password', requireAuth, async (req, res, next) => {
  try {
    const parsed = changePasswordSchema.parse(req.body);
    const user = db
      .select()
      .from(users)
      .where(eq(users.id, req.user!.id))
      .get();

    if (!user) {
      throw new HttpError(404, 'User not found');
    }

    const valid = await bcrypt.compare(parsed.currentPassword, user.passwordHash);
    if (!valid) {
      throw new HttpError(400, 'Current password is incorrect');
    }

    const nextHash = await bcrypt.hash(parsed.newPassword, 12);
    db.update(users)
      .set({ passwordHash: nextHash })
      .where(eq(users.id, user.id))
      .run();

    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});
