import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { eq } from 'drizzle-orm';
import { env } from '../config/env.js';
import { db } from '../db/index.js';
import { sessions, users } from '../db/schema.js';

export const SESSION_COOKIE_NAME = 'shielddeck_session';
const SESSION_TTL_MS = 14 * 24 * 60 * 60 * 1000;

export interface AuthenticatedUser {
  id: number;
  username: string;
}

declare global {
  namespace Express {
    interface Request {
      user?: AuthenticatedUser;
      sessionId?: string;
    }
  }
}

export function hasAdminUser(): boolean {
  const existing = db.select({ id: users.id }).from(users).limit(1).get();
  return Boolean(existing);
}

export function createSession(userId: number, res: Response): string {
  const sessionId = crypto.randomBytes(32).toString('hex');
  const now = new Date();
  const expiresAt = new Date(now.getTime() + SESSION_TTL_MS);

  db.insert(sessions)
    .values({
      id: sessionId,
      userId,
      createdAt: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
    })
    .run();

  res.cookie(SESSION_COOKIE_NAME, sessionId, {
    httpOnly: true,
    signed: true,
    sameSite: 'lax',
    secure: env.cookieSecure,
    expires: expiresAt,
    path: '/',
  });

  return sessionId;
}

export function clearSession(req: Request, res: Response): void {
  const rawCookie = req.signedCookies?.[SESSION_COOKIE_NAME] as
    | string
    | undefined;
  if (rawCookie) {
    db.delete(sessions).where(eq(sessions.id, rawCookie)).run();
  }
  res.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
}

export function resolveSessionUser(req: Request): AuthenticatedUser | null {
  if (env.demoMode) {
    return { id: 1, username: 'demo' };
  }

  const sessionId = req.signedCookies?.[SESSION_COOKIE_NAME] as
    | string
    | undefined;
  if (!sessionId) {
    return null;
  }

  const row = db
    .select({
      sessionId: sessions.id,
      expiresAt: sessions.expiresAt,
      userId: users.id,
      username: users.username,
    })
    .from(sessions)
    .innerJoin(users, eq(sessions.userId, users.id))
    .where(eq(sessions.id, sessionId))
    .get();

  if (!row) {
    return null;
  }

  if (new Date(row.expiresAt).getTime() <= Date.now()) {
    db.delete(sessions).where(eq(sessions.id, sessionId)).run();
    return null;
  }

  req.sessionId = row.sessionId;
  return { id: row.userId, username: row.username };
}

export function requireAuth(
  req: Request,
  res: Response,
  next: NextFunction,
): void {
  if (env.demoMode) {
    req.user = { id: 1, username: 'demo' };
    next();
    return;
  }
  const user = resolveSessionUser(req);
  if (!user) {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }
  req.user = user;
  next();
}

export function demoReadOnlyGuard(
  req: Request,
  res: Response,
  next: NextFunction,
): void {
  if (!env.demoMode) {
    next();
    return;
  }
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    next();
    return;
  }
  res.status(403).json({
    error: 'Read-only demo mode — changes are disabled.',
    demoMode: true,
  });
}
