import { eq } from 'drizzle-orm';
import { db } from '../db/index.js';
import { servers } from '../db/schema.js';
import { dispatchHostKeyMismatchAlert } from './notifier.js';
import type { HostKeyMismatchError, VerifiedHostKey } from './ssh-client.js';

export function persistVerifiedHostKey(
  serverId: number,
  existing: {
    hostKeyFingerprint: string | null;
    hostKeyAlgorithm: string | null;
    hostKeyMismatch: boolean;
  },
  hostKey: VerifiedHostKey | null,
): void {
  if (!hostKey) return;
  const now = new Date().toISOString();

  // Rule 3: Auto-pin legacy servers that have no pinned fingerprint yet
  if (!existing.hostKeyFingerprint) {
    db.update(servers)
      .set({
        hostKeyFingerprint: hostKey.fingerprint,
        hostKeyAlgorithm: hostKey.algorithm,
        hostKeyVerifiedAt: now,
        hostKeyMismatch: false,
        hostKeyMismatchFingerprint: null,
        updatedAt: now,
      })
      .where(eq(servers.id, serverId))
      .run();
    return;
  }

  // Verified match against pinned fingerprint: clear any stale mismatch flag / fill algorithm
  if (
    existing.hostKeyFingerprint === hostKey.fingerprint &&
    (existing.hostKeyMismatch || !existing.hostKeyAlgorithm)
  ) {
    db.update(servers)
      .set({
        hostKeyAlgorithm: existing.hostKeyAlgorithm ?? hostKey.algorithm,
        hostKeyMismatch: false,
        hostKeyMismatchFingerprint: null,
        updatedAt: now,
      })
      .where(eq(servers.id, serverId))
      .run();
  }
}

export async function recordHostKeyMismatchAndAlert(
  server: { id: number; name: string; host: string; port: number },
  err: HostKeyMismatchError,
  context: 'scan' | 'discover' | 'test',
): Promise<void> {
  const now = new Date().toISOString();
  db.update(servers)
    .set({
      hostKeyMismatch: true,
      hostKeyMismatchFingerprint: err.received,
      connectionStatus: 'offline',
      lastError: err.message,
      updatedAt: now,
    })
    .where(eq(servers.id, server.id))
    .run();

  try {
    await dispatchHostKeyMismatchAlert({
      serverName: server.name,
      host: server.host,
      port: server.port,
      expectedFingerprint: err.expected,
      receivedFingerprint: err.received,
      algorithm: err.algorithm,
      context,
    });
  } catch (alertErr) {
    console.error(
      `[ShieldDeck] Failed to dispatch host key mismatch alert for "${server.name}":`,
      alertErr,
    );
  }
}
