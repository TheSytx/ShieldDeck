import crypto from 'node:crypto';
import { env } from '../config/env.js';
import { hasAdminUser } from '../middleware/auth.js';

let activeSetupToken: string | null = null;

/**
 * Initialize a one-time setup token only when no admin user exists yet.
 * Existing installations with an admin account are completely untouched.
 */
export function initSetupToken(): void {
  if (env.demoMode || hasAdminUser()) {
    activeSetupToken = null;
    return;
  }

  const configured = env.setupToken;
  activeSetupToken = configured || crypto.randomBytes(18).toString('hex');

  console.log('');
  console.log('==================================================================');
  console.log(`  ShieldDeck First-Run Setup Token: ${activeSetupToken}`);
  console.log('  Enter this token on /setup (or set SETUP_TOKEN env var).');
  console.log('==================================================================');
  console.log('');
}

export function verifySetupToken(candidate: string | undefined | null): boolean {
  if (!activeSetupToken || typeof candidate !== 'string') {
    return false;
  }
  const provided = candidate.trim();
  if (!provided) {
    return false;
  }

  const expectedBuf = Buffer.from(activeSetupToken, 'utf8');
  const providedBuf = Buffer.from(provided, 'utf8');
  if (expectedBuf.length !== providedBuf.length) {
    return false;
  }

  return crypto.timingSafeEqual(expectedBuf, providedBuf);
}

export function invalidateSetupToken(): void {
  activeSetupToken = null;
}
