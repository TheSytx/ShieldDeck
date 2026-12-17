import crypto from 'node:crypto';
import fs from 'node:fs';
import { env } from '../config/env.js';

let cachedKey: Buffer | null = null;
let cachedRawSecret: string | null = null;

function resolveRawSecret(): string {
  if (cachedRawSecret) {
    return cachedRawSecret;
  }

  if (env.demoMode) {
    cachedRawSecret = crypto.randomBytes(48).toString('hex');
    return cachedRawSecret;
  }

  if (env.appSecret && env.appSecret.length >= 16) {
    cachedRawSecret = env.appSecret;
    return cachedRawSecret;
  }

  if (fs.existsSync(env.secretPath)) {
    const existing = fs.readFileSync(env.secretPath, 'utf8').trim();
    if (existing.length >= 32) {
      cachedRawSecret = existing;
      return cachedRawSecret;
    }
  }

  const generated = crypto.randomBytes(48).toString('hex');
  fs.writeFileSync(env.secretPath, `${generated}\n`, { mode: 0o600 });
  cachedRawSecret = generated;
  return cachedRawSecret;
}

export function getMasterKey(): Buffer {
  if (cachedKey) {
    return cachedKey;
  }
  const secret = resolveRawSecret();
  cachedKey = crypto.createHash('sha256').update(secret).digest();
  return cachedKey;
}

export function getCookieSecret(): string {
  return crypto
    .createHmac('sha256', getMasterKey())
    .update('shielddeck-cookie-signing-key')
    .digest('hex');
}

export function encryptSecret(plaintext: string): string {
  const key = getMasterKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([
    cipher.update(plaintext, 'utf8'),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();
  return `v1:${iv.toString('base64')}:${authTag.toString('base64')}:${encrypted.toString('base64')}`;
}

export function decryptSecret(payload: string): string {
  const parts = payload.split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new Error('Invalid encrypted payload format');
  }
  const [, ivB64, tagB64, dataB64] = parts;
  const key = getMasterKey();
  const iv = Buffer.from(ivB64, 'base64');
  const authTag = Buffer.from(tagB64, 'base64');
  const encrypted = Buffer.from(dataB64, 'base64');

  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([
    decipher.update(encrypted),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}
