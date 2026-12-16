import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { normalizeSeverity, type SeverityLevel } from '@shielddeck/shared';
import { env } from '../config/env.js';
import { runtimeCache } from '../lib/cache.js';
import { getSetting, setSetting } from '../lib/settings-store.js';
import {
  maskSecrets,
  parseDockerImageRef,
  resolveRegistryCredential,
} from './registry-credentials.js';

const SIX_HOURS_MS = 6 * 60 * 60 * 1000;

export interface TrivyParsedFinding {
  cveId: string;
  pkgName: string;
  pkgPath: string | null;
  installedVersion: string;
  fixedVersion: string | null;
  isFixable: boolean;
  severity: SeverityLevel;
  cvssScore: number | null;
  cvssVector: string | null;
  title: string | null;
  description: string | null;
  primaryUrl: string | null;
  references: string[];
  publishedDate: string | null;
}

export interface TrivyScanOutcome {
  findings: TrivyParsedFinding[];
  warning: string | null;
  packagesScanned: number;
  detectedOs: string | null;
}

interface RawTrivyVuln {
  VulnerabilityID?: string;
  PkgName?: string;
  PkgPath?: string;
  InstalledVersion?: string;
  FixedVersion?: string;
  Severity?: string;
  Title?: string;
  Description?: string;
  PrimaryURL?: string;
  References?: string[];
  PublishedDate?: string;
  CVSS?: Record<
    string,
    {
      V3Score?: number;
      V3Vector?: string;
      V2Score?: number;
      V2Vector?: string;
    }
  >;
}

interface RawTrivyReport {
  Metadata?: {
    OS?: {
      Family?: string;
      Name?: string;
    };
  };
  Results?: Array<{
    Target?: string;
    Type?: string;
    Packages?: Array<unknown>;
    Vulnerabilities?: RawTrivyVuln[];
  }>;
}

export const SCAN_CANCELLED_MESSAGE = '__SCAN_CANCELLED__';

function runProcess(
  command: string,
  args: string[],
  timeoutMs = 10 * 60 * 1000,
  signal?: AbortSignal,
  extraEnv?: Record<string, string>,
  secretsToMask: string[] = [],
): Promise<{ stdout: string; stderr: string; code: number }> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error(SCAN_CANCELLED_MESSAGE));
      return;
    }

    const child = spawn(command, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: {
        ...process.env,
        TRIVY_CACHE_DIR: env.trivyCacheDir,
        TRIVY_NO_PROGRESS: 'true',
        ...(extraEnv ?? {}),
      },
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let settled = false;

    const cleanup = () => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
    };

    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      try {
        child.kill('SIGTERM');
      } catch {
        // Ignore if already exited
      }
      const forceKill = setTimeout(() => {
        try {
          if (child.exitCode === null && child.signalCode === null) {
            child.kill('SIGKILL');
          }
        } catch {
          // Ignore if already exited
        }
      }, 2000);
      forceKill.unref();
      reject(new Error(SCAN_CANCELLED_MESSAGE));
    };

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      try {
        child.kill('SIGKILL');
      } catch {
        // Ignore if already exited
      }
      reject(new Error(`Trivy timed out after ${Math.round(timeoutMs / 1000)}s`));
    }, timeoutMs);

    signal?.addEventListener('abort', onAbort, { once: true });

    child.stdout.on('data', (chunk: Buffer) => stdoutChunks.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => stderrChunks.push(chunk));

    child.on('error', (err) => {
      cleanup();
      if (settled) return;
      settled = true;
      reject(err);
    });

    child.on('close', (code) => {
      cleanup();
      if (settled) return;
      settled = true;
      const rawStdout = Buffer.concat(stdoutChunks).toString('utf8');
      const rawStderr = Buffer.concat(stderrChunks).toString('utf8');
      resolve({
        stdout: secretsToMask.length > 0 ? maskSecrets(rawStdout, secretsToMask) : rawStdout,
        stderr: secretsToMask.length > 0 ? maskSecrets(rawStderr, secretsToMask) : rawStderr,
        code: code ?? 1,
      });
    });
  });
}

export async function getTrivyVersion(): Promise<string | null> {
  const cached = runtimeCache.get('trivy_version');
  if (cached) return cached;

  try {
    const res = await runProcess(env.trivyBin, ['--version'], 10000);
    if (res.code === 0) {
      const match = res.stdout.match(/Version:\s*([^\s\r\n]+)/i);
      const version = match?.[1] ?? res.stdout.split(/\r?\n/)[0]?.trim() ?? null;
      if (version) {
        runtimeCache.set('trivy_version', version);
        return version;
      }
    }
  } catch {
    return null;
  }
  return null;
}

function getDbMetadataTimestamp(): number | null {
  const metadataPath = path.join(env.trivyCacheDir, 'db', 'metadata.json');
  try {
    if (fs.existsSync(metadataPath)) {
      const parsed = JSON.parse(fs.readFileSync(metadataPath, 'utf8')) as {
        UpdatedAt?: string;
        DownloadedAt?: string;
      };
      const ts = parsed.DownloadedAt ?? parsed.UpdatedAt;
      if (ts) {
        const ms = Date.parse(ts);
        if (Number.isFinite(ms)) return ms;
      }
      return fs.statSync(metadataPath).mtimeMs;
    }
  } catch {
    // Fall back to app setting timestamp
  }

  const saved = getSetting('trivy_db_updated_at');
  if (saved) {
    const ms = Date.parse(saved);
    if (Number.isFinite(ms)) return ms;
  }

  return null;
}

export async function ensureTrivyDbFresh(
  onLog?: (line: string) => void,
  force = false,
  signal?: AbortSignal,
): Promise<void> {
  if (signal?.aborted) {
    throw new Error(SCAN_CANCELLED_MESSAGE);
  }
  const dbFile = path.join(env.trivyCacheDir, 'db', 'trivy.db');
  const lastUpdatedMs = getDbMetadataTimestamp();
  const dbExists = fs.existsSync(dbFile);
  const isFresh =
    !force &&
    dbExists &&
    lastUpdatedMs !== null &&
    Date.now() - lastUpdatedMs < SIX_HOURS_MS;

  if (isFresh) {
    onLog?.('[trivy] Vulnerability DB cache is fresh (<6h); skipping DB download.');
    return;
  }

  onLog?.('[trivy] Updating vulnerability database cache...');
  const res = await runProcess(
    env.trivyBin,
    [
      'image',
      '--download-db-only',
      '--skip-java-db-update',
      '--no-progress',
      '--cache-dir',
      env.trivyCacheDir,
    ],
    5 * 60 * 1000,
    signal,
  );

  if (res.code !== 0) {
    const detail = (res.stderr || res.stdout).trim();
    throw new Error(`Failed to update Trivy DB: ${detail || `exit code ${res.code}`}`);
  }

  const now = new Date().toISOString();
  setSetting('trivy_db_updated_at', now);
  onLog?.('[trivy] Vulnerability database updated successfully.');
}

function extractCvss(cvss?: RawTrivyVuln['CVSS']): {
  score: number | null;
  vector: string | null;
} {
  if (!cvss) return { score: null, vector: null };
  const preferredSources = ['nvd', 'ghsa', 'redhat', 'ubuntu', 'bitnami'];
  for (const source of preferredSources) {
    const entry = cvss[source];
    if (entry?.V3Score !== undefined) {
      return { score: entry.V3Score, vector: entry.V3Vector ?? null };
    }
  }
  for (const entry of Object.values(cvss)) {
    if (entry?.V3Score !== undefined) {
      return { score: entry.V3Score, vector: entry.V3Vector ?? null };
    }
    if (entry?.V2Score !== undefined) {
      return { score: entry.V2Score, vector: entry.V2Vector ?? null };
    }
  }
  return { score: null, vector: null };
}

function parseTrivyReport(stdout: string): {
  findings: TrivyParsedFinding[];
  packagesScanned: number;
  detectedOs: string | null;
} {
  const trimmed = stdout.trim();
  if (!trimmed) {
    return { findings: [], packagesScanned: 0, detectedOs: null };
  }

  const report = JSON.parse(trimmed) as RawTrivyReport;
  const findings: TrivyParsedFinding[] = [];
  let packagesScanned = 0;

  const osFamily = report.Metadata?.OS?.Family?.trim();
  const osName = report.Metadata?.OS?.Name?.trim();
  const detectedOs =
    osFamily && osFamily.toLowerCase() !== 'none'
      ? [osFamily, osName].filter(Boolean).join(' ')
      : null;

  for (const result of report.Results ?? []) {
    if (Array.isArray(result.Packages)) {
      packagesScanned += result.Packages.length;
    }
    for (const vuln of result.Vulnerabilities ?? []) {
      if (!vuln.VulnerabilityID || !vuln.PkgName) continue;
      const fixedVersion = vuln.FixedVersion?.trim() || null;
      const cvss = extractCvss(vuln.CVSS);
      const references = Array.from(
        new Set(
          [vuln.PrimaryURL, ...(vuln.References ?? [])].filter(
            (url): url is string => Boolean(url && url.startsWith('http')),
          ),
        ),
      ).slice(0, 12);

      findings.push({
        cveId: vuln.VulnerabilityID.trim(),
        pkgName: vuln.PkgName.trim(),
        pkgPath: vuln.PkgPath?.trim() || result.Target || null,
        installedVersion: vuln.InstalledVersion?.trim() || 'unknown',
        fixedVersion,
        isFixable: Boolean(fixedVersion),
        severity: normalizeSeverity(vuln.Severity),
        cvssScore: cvss.score,
        cvssVector: cvss.vector,
        title: vuln.Title?.trim() || null,
        description: vuln.Description?.trim() || null,
        primaryUrl: vuln.PrimaryURL?.trim() || references[0] || null,
        references,
        publishedDate: vuln.PublishedDate?.trim() || null,
      });
    }
  }

  return { findings, packagesScanned, detectedOs };
}

const COMMON_SCAN_FLAGS = [
  '--skip-db-update',
  '--skip-java-db-update',
  '--scanners',
  'vuln',
  '--no-progress',
  '--format',
  'json',
];

export async function runTrivyRootfs(
  rootfsDir: string,
  onLog?: (line: string) => void,
  signal?: AbortSignal,
  ignoreUnfixed = true,
): Promise<TrivyScanOutcome> {
  onLog?.(
    `[trivy] Running rootfs scan on staged OS metadata${ignoreUnfixed ? ' (fixable only)' : ''}...`,
  );
  const args = [
    'rootfs',
    ...COMMON_SCAN_FLAGS,
    ...(ignoreUnfixed ? ['--ignore-unfixed'] : []),
    '--list-all-pkgs',
    '--cache-dir',
    env.trivyCacheDir,
    rootfsDir,
  ];
  const res = await runProcess(env.trivyBin, args, 10 * 60 * 1000, signal);

  if (res.code !== 0) {
    const detail = (res.stderr || res.stdout).trim();
    throw new Error(`Trivy rootfs failed: ${detail || `exit code ${res.code}`}`);
  }

  const parsed = parseTrivyReport(res.stdout);
  if (!parsed.detectedOs) {
    const warning =
      'Trivy could not detect the OS family from staged files (check /etc/os-release, /etc/lsb-release, /etc/debian_version, or /etc/alpine-release).';
    onLog?.(`[warn] ${warning}`);
    return {
      findings: [],
      warning,
      packagesScanned: parsed.packagesScanned,
      detectedOs: null,
    };
  }

  onLog?.(
    `[trivy] Detected OS "${parsed.detectedOs}" — scanned ${parsed.packagesScanned} OS package(s).`,
  );

  return {
    findings: parsed.findings,
    warning: null,
    packagesScanned: parsed.packagesScanned,
    detectedOs: parsed.detectedOs,
  };
}

export async function runTrivyFs(
  fsDir: string,
  onLog?: (line: string) => void,
  signal?: AbortSignal,
  ignoreUnfixed = true,
): Promise<TrivyScanOutcome> {
  onLog?.(
    `[trivy] Running fs scan on staged Node.js lockfile${ignoreUnfixed ? ' (fixable only)' : ''}...`,
  );
  const args = [
    'fs',
    ...COMMON_SCAN_FLAGS,
    ...(ignoreUnfixed ? ['--ignore-unfixed'] : []),
    '--list-all-pkgs',
    '--cache-dir',
    env.trivyCacheDir,
    fsDir,
  ];
  const res = await runProcess(env.trivyBin, args, 10 * 60 * 1000, signal);

  if (res.code !== 0) {
    const detail = (res.stderr || res.stdout).trim();
    throw new Error(`Trivy fs failed: ${detail || `exit code ${res.code}`}`);
  }

  const parsed = parseTrivyReport(res.stdout);
  onLog?.(`[trivy] Scanned ${parsed.packagesScanned} Node.js package(s).`);

  return {
    findings: parsed.findings,
    warning: null,
    packagesScanned: parsed.packagesScanned,
    detectedOs: parsed.detectedOs,
  };
}

function isLocalOrUnreachableImageError(stderr: string): boolean {
  const lower = stderr.toLowerCase();
  return (
    lower.includes('manifest unknown') ||
    lower.includes('name unknown') ||
    lower.includes('unauthorized') ||
    lower.includes('denied: requested access') ||
    lower.includes('no such image') ||
    lower.includes('unable to find the specified image') ||
    lower.includes('toomanyrequests') ||
    lower.includes('not found')
  );
}

export async function runTrivyImage(
  imageRef: string,
  onLog?: (line: string) => void,
  signal?: AbortSignal,
  ignoreUnfixed = true,
): Promise<TrivyScanOutcome> {
  const parsedRef = parseDockerImageRef(imageRef);
  const credential = !parsedRef.isLocalOnly
    ? resolveRegistryCredential(parsedRef.registry)
    : null;

  if (credential) {
    onLog?.(
      `[trivy] Scanning Docker image ${imageRef} using stored ${credential.registry} credentials (${credential.username})${ignoreUnfixed ? ' (fixable only)' : ''}...`,
    );
  } else {
    onLog?.(
      `[trivy] Scanning Docker image ${imageRef}${ignoreUnfixed ? ' (fixable only)' : ''}...`,
    );
  }

  const args = [
    'image',
    ...COMMON_SCAN_FLAGS,
    ...(ignoreUnfixed ? ['--ignore-unfixed'] : []),
    '--cache-dir',
    env.trivyCacheDir,
    imageRef,
  ];
  const extraEnv = credential
    ? {
        TRIVY_USERNAME: credential.username,
        TRIVY_PASSWORD: credential.secret,
      }
    : undefined;
  const secretsToMask = credential ? [credential.secret] : [];

  const res = await runProcess(
    env.trivyBin,
    args,
    10 * 60 * 1000,
    signal,
    extraEnv,
    secretsToMask,
  );

  if (res.code !== 0) {
    const detail = maskSecrets((res.stderr || res.stdout).trim(), secretsToMask);
    if (isLocalOrUnreachableImageError(detail)) {
      const warning = credential
        ? `Image "${imageRef}" could not be pulled from ${credential.registry} (check token permissions or image visibility).`
        : `Image "${imageRef}" could not be pulled from a public registry (likely locally built or private registry credentials required in Settings).`;
      onLog?.(`[warn] ${warning}`);
      return {
        findings: [],
        warning,
        packagesScanned: 0,
        detectedOs: null,
      };
    }
    throw new Error(
      maskSecrets(
        `Trivy image scan failed for ${imageRef}: ${detail || `exit code ${res.code}`}`,
        secretsToMask,
      ),
    );
  }

  const parsed = parseTrivyReport(res.stdout);
  return {
    findings: parsed.findings,
    warning: null,
    packagesScanned: parsed.packagesScanned,
    detectedOs: parsed.detectedOs,
  };
}
