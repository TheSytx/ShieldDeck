import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Client as Ssh2Client, type ConnectConfig, type SFTPWrapper } from 'ssh2';
import type { SshAuthType, SshTestResult } from '@shielddeck/shared';
import { env } from '../config/env.js';
import { decryptSecret } from '../lib/crypto.js';

export interface VerifiedHostKey {
  fingerprint: string;
  algorithm: string;
}

export class HostKeyMismatchError extends Error {
  readonly expected: string;
  readonly received: string;
  readonly algorithm: string;

  constructor(expected: string, received: string, algorithm: string) {
    super(
      `SSH host key mismatch: expected ${expected}, received ${received} (${algorithm}). Possible MITM attack or host reinstall.`,
    );
    this.name = 'HostKeyMismatchError';
    this.expected = expected;
    this.received = received;
    this.algorithm = algorithm;
  }
}

export function parseSshHostKey(keyBuffer: Buffer): VerifiedHostKey {
  const hash = crypto
    .createHash('sha256')
    .update(keyBuffer)
    .digest('base64')
    .replace(/=+$/, '');
  const fingerprint = `SHA256:${hash}`;

  let algorithm = 'unknown';
  if (keyBuffer.length >= 4) {
    const algoLen = keyBuffer.readUInt32BE(0);
    if (algoLen > 0 && algoLen <= 128 && 4 + algoLen <= keyBuffer.length) {
      const candidate = keyBuffer.subarray(4, 4 + algoLen).toString('ascii');
      if (/^[a-zA-Z0-9@._-]+$/.test(candidate)) {
        algorithm = candidate;
      }
    }
  }

  return { fingerprint, algorithm };
}

export function verifyHostKeyAgainstPinned(
  keyBuffer: Buffer,
  expectedFingerprint?: string | null,
): { ok: boolean; hostKey: VerifiedHostKey; mismatchError: HostKeyMismatchError | null } {
  const hostKey = parseSshHostKey(keyBuffer);
  const expected = expectedFingerprint?.trim() || null;
  if (expected && hostKey.fingerprint !== expected) {
    return {
      ok: false,
      hostKey,
      mismatchError: new HostKeyMismatchError(
        expected,
        hostKey.fingerprint,
        hostKey.algorithm,
      ),
    };
  }
  return { ok: true, hostKey, mismatchError: null };
}

export interface SshConnectionConfig {
  host: string;
  port: number;
  username: string;
  authType: SshAuthType;
  credential: string;
  passphrase?: string | null;
  expectedHostKeyFingerprint?: string | null;
}

export interface ExecResult {
  stdout: string;
  stderr: string;
  code: number;
}

export function buildSshConfigFromEncrypted(server: {
  host: string;
  port: number;
  username: string;
  authType: string;
  encryptedCredential: string;
  encryptedPassphrase: string | null;
  hostKeyFingerprint?: string | null;
}): SshConnectionConfig {
  return {
    host: server.host,
    port: server.port,
    username: server.username,
    authType: server.authType === 'password' ? 'password' : 'key',
    credential: decryptSecret(server.encryptedCredential),
    passphrase: server.encryptedPassphrase
      ? decryptSecret(server.encryptedPassphrase)
      : null,
    expectedHostKeyFingerprint: server.hostKeyFingerprint ?? null,
  };
}

function toConnectConfig(
  config: SshConnectionConfig,
  hostVerifier: (key: Buffer) => boolean,
): ConnectConfig {
  const base: ConnectConfig = {
    host: config.host,
    port: config.port || 22,
    username: config.username,
    readyTimeout: 15000,
    keepaliveInterval: 10000,
    hostVerifier,
  };

  if (config.authType === 'password') {
    base.password = config.credential;
  } else {
    base.privateKey = config.credential;
    if (config.passphrase) {
      base.passphrase = config.passphrase;
    }
  }

  return base;
}

export async function withSshClient<T>(
  config: SshConnectionConfig,
  fn: (client: Ssh2Client, hostKey: VerifiedHostKey | null) => Promise<T>,
  signal?: AbortSignal,
): Promise<T> {
  if (env.demoMode) {
    throw new Error('Read-only demo mode — external SSH connections are disabled.');
  }
  if (signal?.aborted) {
    throw new Error('__SCAN_CANCELLED__');
  }

  const client = new Ssh2Client();
  let verifiedHostKey: VerifiedHostKey | null = null;
  let mismatchError: HostKeyMismatchError | null = null;

  const hostVerifier = (key: Buffer): boolean => {
    const keyBuf = Buffer.isBuffer(key) ? key : Buffer.from(key);
    const check = verifyHostKeyAgainstPinned(
      keyBuf,
      config.expectedHostKeyFingerprint,
    );
    verifiedHostKey = check.hostKey;
    if (!check.ok && check.mismatchError) {
      mismatchError = check.mismatchError;
      return false;
    }
    return true;
  };

  const onSessionAbort = () => {
    try {
      client.destroy();
    } catch {
      try {
        client.end();
      } catch {
        // Ignore disconnect errors
      }
    }
  };

  signal?.addEventListener('abort', onSessionAbort, { once: true });

  try {
    await new Promise<void>((resolve, reject) => {
      if (signal?.aborted) {
        reject(new Error('__SCAN_CANCELLED__'));
        return;
      }

      let settled = false;
      const onConnectAbort = () => {
        if (settled) return;
        settled = true;
        client.off('ready', onReady);
        client.off('error', onError);
        reject(new Error('__SCAN_CANCELLED__'));
      };
      const onReady = () => {
        if (settled) return;
        settled = true;
        client.off('error', onError);
        signal?.removeEventListener('abort', onConnectAbort);
        resolve();
      };
      const onError = (err: Error) => {
        if (settled) return;
        settled = true;
        client.off('ready', onReady);
        signal?.removeEventListener('abort', onConnectAbort);
        if (mismatchError) {
          reject(mismatchError);
          return;
        }
        reject(signal?.aborted ? new Error('__SCAN_CANCELLED__') : err);
      };

      client.once('ready', onReady);
      client.once('error', onError);
      signal?.addEventListener('abort', onConnectAbort, { once: true });

      try {
        client.connect(toConnectConfig(config, hostVerifier));
      } catch (err) {
        settled = true;
        signal?.removeEventListener('abort', onConnectAbort);
        reject(mismatchError ?? err);
      }
    });

    return await fn(client, verifiedHostKey);
  } finally {
    signal?.removeEventListener('abort', onSessionAbort);
    try {
      client.end();
    } catch {
      // Ignore disconnect errors
    }
  }
}

export function execCommand(
  client: Ssh2Client,
  command: string,
  timeoutMs = 30000,
  signal?: AbortSignal,
): Promise<ExecResult> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error('__SCAN_CANCELLED__'));
      return;
    }

    let finished = false;
    let activeStream: { close?: () => void; destroy?: () => void } | null = null;

    const cleanup = () => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
    };

    const onAbort = () => {
      if (finished) return;
      finished = true;
      cleanup();
      try {
        activeStream?.destroy?.();
        activeStream?.close?.();
      } catch {
        // Ignore stream close errors
      }
      reject(new Error('__SCAN_CANCELLED__'));
    };

    const timer = setTimeout(() => {
      if (finished) return;
      finished = true;
      cleanup();
      reject(new Error(`SSH command timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    signal?.addEventListener('abort', onAbort, { once: true });

    client.exec(command, (err, stream) => {
      if (err) {
        cleanup();
        if (!finished) {
          finished = true;
          reject(signal?.aborted ? new Error('__SCAN_CANCELLED__') : err);
        }
        return;
      }

      activeStream = stream;
      if (finished) {
        try {
          stream.destroy();
        } catch {
          // Ignore
        }
        return;
      }

      const stdoutChunks: Buffer[] = [];
      const stderrChunks: Buffer[] = [];

      stream.on('data', (chunk: Buffer) => {
        stdoutChunks.push(chunk);
      });

      stream.stderr.on('data', (chunk: Buffer) => {
        stderrChunks.push(chunk);
      });

      stream.on('close', (code: number | null) => {
        cleanup();
        if (finished) return;
        finished = true;
        resolve({
          stdout: Buffer.concat(stdoutChunks).toString('utf8'),
          stderr: Buffer.concat(stderrChunks).toString('utf8'),
          code: code ?? 0,
        });
      });

      stream.on('error', (streamErr: Error) => {
        cleanup();
        if (finished) return;
        finished = true;
        reject(signal?.aborted ? new Error('__SCAN_CANCELLED__') : streamErr);
      });
    });
  });
}

function openSftp(client: Ssh2Client): Promise<SFTPWrapper> {
  return new Promise((resolve, reject) => {
    client.sftp((err, sftp) => {
      if (err) reject(err);
      else resolve(sftp);
    });
  });
}

export async function downloadRemoteFile(
  client: Ssh2Client,
  remotePath: string,
  localPath: string,
  signal?: AbortSignal,
): Promise<boolean> {
  if (signal?.aborted) {
    throw new Error('__SCAN_CANCELLED__');
  }
  fs.mkdirSync(path.dirname(localPath), { recursive: true });

  try {
    const sftp = await openSftp(client);
    await new Promise<void>((resolve, reject) => {
      if (signal?.aborted) {
        sftp.end();
        reject(new Error('__SCAN_CANCELLED__'));
        return;
      }
      const onAbort = () => {
        try {
          sftp.end();
        } catch {
          // Ignore
        }
        reject(new Error('__SCAN_CANCELLED__'));
      };
      signal?.addEventListener('abort', onAbort, { once: true });

      sftp.fastGet(remotePath, localPath, (err) => {
        signal?.removeEventListener('abort', onAbort);
        try {
          sftp.end();
        } catch {
          // Ignore
        }
        if (err) reject(err);
        else resolve();
      });
    });
    return true;
  } catch (err) {
    if (
      signal?.aborted ||
      (err instanceof Error && err.message === '__SCAN_CANCELLED__')
    ) {
      throw new Error('__SCAN_CANCELLED__');
    }
    // Fallback to cat via SSH exec when SFTP subsystem is disabled on minimal hosts
    const escaped = remotePath.replace(/'/g, `'\\''`);
    const res = await execCommand(
      client,
      `test -r '${escaped}' && cat '${escaped}' 2>/dev/null`,
      30000,
      signal,
    );
    if (res.code !== 0) {
      return false;
    }
    fs.writeFileSync(localPath, res.stdout, 'utf8');
    return true;
  }
}

export async function downloadRemoteDirectoryFiles(
  client: Ssh2Client,
  remoteDir: string,
  localDir: string,
  maxFiles = 500,
  signal?: AbortSignal,
): Promise<number> {
  if (signal?.aborted) {
    throw new Error('__SCAN_CANCELLED__');
  }
  const escaped = remoteDir.replace(/'/g, `'\\''`);
  const listRes = await execCommand(
    client,
    `if [ -d '${escaped}' ] && [ -r '${escaped}' ] && [ -x '${escaped}' ]; then find '${escaped}' -maxdepth 1 -type f 2>/dev/null | head -n ${maxFiles} || true; fi`,
    15000,
    signal,
  );
  const files = listRes.stdout
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  if (files.length === 0) return 0;

  fs.mkdirSync(localDir, { recursive: true });
  let downloaded = 0;
  for (const remoteFile of files) {
    if (signal?.aborted) {
      throw new Error('__SCAN_CANCELLED__');
    }
    const base = path.posix.basename(remoteFile);
    const ok = await downloadRemoteFile(
      client,
      remoteFile,
      path.join(localDir, base),
      signal,
    );
    if (ok) downloaded += 1;
  }
  return downloaded;
}

export function parseOsRelease(raw: string): {
  osName: string | null;
  osId: string | null;
  osVersion: string | null;
} {
  const map = new Map<string, string>();
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIndex = trimmed.indexOf('=');
    if (eqIndex <= 0) continue;
    const key = trimmed.slice(0, eqIndex).trim();
    let val = trimmed.slice(eqIndex + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    map.set(key, val);
  }

  return {
    osName: map.get('PRETTY_NAME') ?? map.get('NAME') ?? null,
    osId: map.get('ID')?.toLowerCase() ?? null,
    osVersion: map.get('VERSION_ID') ?? null,
  };
}

export interface RebootRequiredStatus {
  rebootRequired: boolean;
  rebootRequiredPkgs: string[];
}

export async function detectRebootRequired(
  client: Ssh2Client,
  signal?: AbortSignal,
): Promise<RebootRequiredStatus> {
  const script = [
    'if [ -f /var/run/reboot-required ]; then',
    '  echo "__REBOOT_REQUIRED__"',
    '  if [ -f /var/run/reboot-required.pkgs ]; then',
    '    cat /var/run/reboot-required.pkgs 2>/dev/null || true',
    '  fi',
    'elif command -v needs-restarting >/dev/null 2>&1; then',
    '  if ! needs-restarting -r >/dev/null 2>&1; then',
    '    echo "__REBOOT_REQUIRED__"',
    '  fi',
    'fi',
  ].join('\n');

  try {
    const res = await execCommand(client, script, 10_000, signal);
    const lines = res.stdout
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    const rebootRequired = lines.includes('__REBOOT_REQUIRED__');
    if (!rebootRequired) {
      return { rebootRequired: false, rebootRequiredPkgs: [] };
    }
    const pkgs = Array.from(
      new Set(lines.filter((l) => l !== '__REBOOT_REQUIRED__')),
    ).slice(0, 50);
    return { rebootRequired: true, rebootRequiredPkgs: pkgs };
  } catch (err) {
    if (
      signal?.aborted ||
      (err instanceof Error && err.message === '__SCAN_CANCELLED__')
    ) {
      throw err;
    }
    return { rebootRequired: false, rebootRequiredPkgs: [] };
  }
}

export async function testSshConnection(
  config: SshConnectionConfig,
): Promise<SshTestResult> {
  const start = Date.now();
  try {
    return await withSshClient(config, async (client, hostKey) => {
      const osRes = await execCommand(client, 'cat /etc/os-release 2>/dev/null || true');
      const kernelRes = await execCommand(client, 'uname -sr 2>/dev/null || true');
      const dockerRes = await execCommand(
        client,
        "docker version --format '{{.Server.Version}}' 2>/dev/null || true",
        10000,
      );
      const rebootStatus = await detectRebootRequired(client);

      const parsedOs = parseOsRelease(osRes.stdout);
      const dockerVersion = dockerRes.stdout.trim() || null;
      const dockerAvailable = Boolean(dockerVersion && dockerRes.code === 0);
      const latencyMs = Date.now() - start;

      return {
        ok: true,
        latencyMs,
        osName: parsedOs.osName,
        osId: parsedOs.osId,
        osVersion: parsedOs.osVersion,
        kernel: kernelRes.stdout.trim() || null,
        dockerAvailable,
        dockerVersion,
        rebootRequired: rebootStatus.rebootRequired,
        rebootRequiredPkgs: rebootStatus.rebootRequiredPkgs,
        hostKeyFingerprint: hostKey?.fingerprint ?? null,
        hostKeyAlgorithm: hostKey?.algorithm ?? null,
        hostKeyMismatch: false,
        expectedHostKeyFingerprint: config.expectedHostKeyFingerprint ?? null,
        message: dockerAvailable
          ? `Connected in ${latencyMs}ms (${parsedOs.osName ?? 'Linux'}, Docker ${dockerVersion})`
          : `Connected in ${latencyMs}ms (${parsedOs.osName ?? 'Linux'}, Docker unavailable)`,
      };
    });
  } catch (err) {
    const latencyMs = Date.now() - start;
    if (err instanceof HostKeyMismatchError) {
      return {
        ok: false,
        latencyMs,
        osName: null,
        osId: null,
        osVersion: null,
        kernel: null,
        dockerAvailable: false,
        dockerVersion: null,
        rebootRequired: false,
        rebootRequiredPkgs: [],
        hostKeyFingerprint: err.received,
        hostKeyAlgorithm: err.algorithm,
        hostKeyMismatch: true,
        expectedHostKeyFingerprint: err.expected,
        message: err.message,
      };
    }
    const message =
      err instanceof Error ? err.message : 'Failed to establish SSH connection';
    return {
      ok: false,
      latencyMs,
      osName: null,
      osId: null,
      osVersion: null,
      kernel: null,
      dockerAvailable: false,
      dockerVersion: null,
      rebootRequired: false,
      rebootRequiredPkgs: [],
      hostKeyFingerprint: null,
      hostKeyAlgorithm: null,
      hostKeyMismatch: false,
      expectedHostKeyFingerprint: config.expectedHostKeyFingerprint ?? null,
      message,
    };
  }
}
