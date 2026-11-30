import fs from 'node:fs';
import path from 'node:path';
import { Client as Ssh2Client, type ConnectConfig, type SFTPWrapper } from 'ssh2';
import type { SshAuthType, SshTestResult } from '@shielddeck/shared';
import { decryptSecret } from '../lib/crypto.js';

export interface SshConnectionConfig {
  host: string;
  port: number;
  username: string;
  authType: SshAuthType;
  credential: string;
  passphrase?: string | null;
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
  };
}

function toConnectConfig(config: SshConnectionConfig): ConnectConfig {
  const base: ConnectConfig = {
    host: config.host,
    port: config.port || 22,
    username: config.username,
    readyTimeout: 15000,
    keepaliveInterval: 10000,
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
  fn: (client: Ssh2Client) => Promise<T>,
): Promise<T> {
  const client = new Ssh2Client();

  await new Promise<void>((resolve, reject) => {
    let settled = false;
    const onReady = () => {
      if (settled) return;
      settled = true;
      client.off('error', onError);
      resolve();
    };
    const onError = (err: Error) => {
      if (settled) return;
      settled = true;
      client.off('ready', onReady);
      reject(err);
    };

    client.once('ready', onReady);
    client.once('error', onError);

    try {
      client.connect(toConnectConfig(config));
    } catch (err) {
      settled = true;
      reject(err);
    }
  });

  try {
    return await fn(client);
  } finally {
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
): Promise<ExecResult> {
  return new Promise((resolve, reject) => {
    let finished = false;
    const timer = setTimeout(() => {
      if (finished) return;
      finished = true;
      reject(new Error(`SSH command timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    client.exec(command, (err, stream) => {
      if (err) {
        clearTimeout(timer);
        if (!finished) {
          finished = true;
          reject(err);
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
        clearTimeout(timer);
        if (finished) return;
        finished = true;
        resolve({
          stdout: Buffer.concat(stdoutChunks).toString('utf8'),
          stderr: Buffer.concat(stderrChunks).toString('utf8'),
          code: code ?? 0,
        });
      });

      stream.on('error', (streamErr: Error) => {
        clearTimeout(timer);
        if (finished) return;
        finished = true;
        reject(streamErr);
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
): Promise<boolean> {
  fs.mkdirSync(path.dirname(localPath), { recursive: true });

  try {
    const sftp = await openSftp(client);
    await new Promise<void>((resolve, reject) => {
      sftp.fastGet(remotePath, localPath, (err) => {
        sftp.end();
        if (err) reject(err);
        else resolve();
      });
    });
    return true;
  } catch {
    // Fallback to cat via SSH exec when SFTP subsystem is disabled on minimal hosts
    const escaped = remotePath.replace(/'/g, `'\\''`);
    const res = await execCommand(
      client,
      `test -f '${escaped}' && cat '${escaped}'`,
      30000,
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
): Promise<number> {
  const escaped = remoteDir.replace(/'/g, `'\\''`);
  const listRes = await execCommand(
    client,
    `if [ -d '${escaped}' ]; then find '${escaped}' -maxdepth 1 -type f 2>/dev/null | head -n ${maxFiles}; fi`,
    15000,
  );
  const files = listRes.stdout
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  if (files.length === 0) return 0;

  fs.mkdirSync(localDir, { recursive: true });
  let downloaded = 0;
  for (const remoteFile of files) {
    const base = path.posix.basename(remoteFile);
    const ok = await downloadRemoteFile(
      client,
      remoteFile,
      path.join(localDir, base),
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

export async function testSshConnection(
  config: SshConnectionConfig,
): Promise<SshTestResult> {
  const start = Date.now();
  try {
    return await withSshClient(config, async (client) => {
      const osRes = await execCommand(client, 'cat /etc/os-release 2>/dev/null || true');
      const kernelRes = await execCommand(client, 'uname -sr 2>/dev/null || true');
      const dockerRes = await execCommand(
        client,
        "docker version --format '{{.Server.Version}}' 2>/dev/null || true",
        10000,
      );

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
        message: dockerAvailable
          ? `Connected in ${latencyMs}ms (${parsedOs.osName ?? 'Linux'}, Docker ${dockerVersion})`
          : `Connected in ${latencyMs}ms (${parsedOs.osName ?? 'Linux'}, Docker unavailable)`,
      };
    });
  } catch (err) {
    const latencyMs = Date.now() - start;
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
      message,
    };
  }
}
