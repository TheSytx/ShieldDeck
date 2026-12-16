import { eq } from 'drizzle-orm';
import type { RegistryCredentialDto, RegistryTestResult } from '@shielddeck/shared';
import { db } from '../db/index.js';
import { registryCredentials } from '../db/schema.js';
import { decryptSecret } from '../lib/crypto.js';

const DOCKER_HUB_ALIASES = new Set([
  'docker.io',
  'index.docker.io',
  'registry-1.docker.io',
  'registry.hub.docker.com',
  'hub.docker.com',
]);

export interface ParsedDockerImageRef {
  raw: string;
  registry: string;
  apiHost: string;
  repository: string;
  tag: string;
  pinnedDigest: string | null;
  isLocalOnly: boolean;
}

export interface DecryptedRegistryCredential {
  id: number;
  name: string;
  registry: string;
  username: string;
  secret: string;
}

export function normalizeRegistryHost(raw: string): string {
  let host = raw.trim().toLowerCase();
  host = host.replace(/^https?:\/\//, '');
  host = host.split('/')[0] ?? host;
  host = host.trim();
  if (!host || DOCKER_HUB_ALIASES.has(host)) {
    return 'docker.io';
  }
  return host;
}

export function getRegistryApiHost(normalizedRegistry: string): string {
  const norm = normalizeRegistryHost(normalizedRegistry);
  return norm === 'docker.io' ? 'registry-1.docker.io' : norm;
}

export function parseDockerImageRef(imageRef: string): ParsedDockerImageRef {
  const raw = imageRef.trim();
  if (!raw || raw.startsWith('sha256:')) {
    return {
      raw,
      registry: 'local',
      apiHost: '',
      repository: raw,
      tag: '',
      pinnedDigest: raw.startsWith('sha256:') ? raw : null,
      isLocalOnly: true,
    };
  }

  let withoutDigest = raw;
  let pinnedDigest: string | null = null;
  const atIndex = raw.indexOf('@');
  if (atIndex !== -1) {
    withoutDigest = raw.slice(0, atIndex);
    pinnedDigest = raw.slice(atIndex + 1).trim() || null;
  }

  // Extract tag (colon after the last slash)
  const lastSlash = withoutDigest.lastIndexOf('/');
  const lastColon = withoutDigest.lastIndexOf(':');
  let namePart = withoutDigest;
  let tag = 'latest';
  if (lastColon > lastSlash) {
    namePart = withoutDigest.slice(0, lastColon);
    tag = withoutDigest.slice(lastColon + 1).trim() || 'latest';
  }

  const slashIdx = namePart.indexOf('/');
  let registry = 'docker.io';
  let repository = namePart;

  if (slashIdx !== -1) {
    const firstSegment = namePart.slice(0, slashIdx);
    if (
      firstSegment.includes('.') ||
      firstSegment.includes(':') ||
      firstSegment === 'localhost'
    ) {
      registry = normalizeRegistryHost(firstSegment);
      repository = namePart.slice(slashIdx + 1);
    }
  }

  if (registry === 'docker.io' && !repository.includes('/')) {
    repository = `library/${repository}`;
  }

  return {
    raw,
    registry,
    apiHost: getRegistryApiHost(registry),
    repository,
    tag,
    pinnedDigest,
    isLocalOnly: false,
  };
}

export function toRegistryDto(
  row: typeof registryCredentials.$inferSelect,
): RegistryCredentialDto {
  return {
    id: row.id,
    name: row.name,
    registry: row.registry,
    username: row.username,
    hasSecret: Boolean(row.secretEncrypted),
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

export function resolveRegistryCredential(
  registryHost: string,
): DecryptedRegistryCredential | null {
  const normalized = normalizeRegistryHost(registryHost);
  const row = db
    .select()
    .from(registryCredentials)
    .where(eq(registryCredentials.registry, normalized))
    .get();
  if (!row) return null;

  try {
    return {
      id: row.id,
      name: row.name,
      registry: row.registry,
      username: row.username,
      secret: decryptSecret(row.secretEncrypted),
    };
  } catch {
    return null;
  }
}

export function maskSecrets(text: string, secrets: Array<string | null | undefined>): string {
  let out = text;
  for (const secret of secrets) {
    if (!secret || secret.length < 4) continue;
    out = out.split(secret).join('***REDACTED***');
  }
  return out;
}

export function parseWwwAuthenticate(header: string): {
  scheme: string;
  params: Record<string, string>;
} | null {
  const trimmed = header.trim();
  const spaceIdx = trimmed.indexOf(' ');
  if (spaceIdx === -1) {
    return { scheme: trimmed.toLowerCase(), params: {} };
  }
  const scheme = trimmed.slice(0, spaceIdx).toLowerCase();
  const rest = trimmed.slice(spaceIdx + 1);
  const params: Record<string, string> = {};
  const regex = /([a-zA-Z0-9_-]+)="([^"]*)"/g;
  let m: RegExpExecArray | null;
  while ((m = regex.exec(rest)) !== null) {
    params[m[1].toLowerCase()] = m[2];
  }
  return { scheme, params };
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs = 10_000,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Lightweight Registry v2 authentication test using GET /v2/ + Bearer/Basic auth.
 * Never downloads image layers or manifests.
 */
export async function testRegistryAuth(input: {
  registry: string;
  username: string;
  secret: string;
}): Promise<RegistryTestResult> {
  const start = Date.now();
  const registry = normalizeRegistryHost(input.registry);
  const apiHost = getRegistryApiHost(registry);
  const basicAuth =
    'Basic ' +
    Buffer.from(`${input.username}:${input.secret}`, 'utf8').toString('base64');

  try {
    const pingUrl = `https://${apiHost}/v2/`;
    const pingRes = await fetchWithTimeout(pingUrl, {
      method: 'GET',
      headers: {
        'User-Agent': 'ShieldDeck-Registry-Check/1.0',
      },
    });

    if (pingRes.status === 200) {
      return {
        ok: true,
        registry,
        status: 200,
        latencyMs: Date.now() - start,
        message: `Connected to ${registry} (HTTP 200).`,
      };
    }

    if (pingRes.status === 401) {
      const wwwAuth = pingRes.headers.get('www-authenticate') ?? '';
      const challenge = parseWwwAuthenticate(wwwAuth);

      if (challenge?.scheme === 'bearer' && challenge.params.realm) {
        const tokenUrl = new URL(challenge.params.realm);
        if (challenge.params.service) {
          tokenUrl.searchParams.set('service', challenge.params.service);
        }
        if (challenge.params.scope) {
          tokenUrl.searchParams.set('scope', challenge.params.scope);
        }

        const tokenRes = await fetchWithTimeout(tokenUrl.toString(), {
          method: 'GET',
          headers: {
            Authorization: basicAuth,
            Accept: 'application/json',
            'User-Agent': 'ShieldDeck-Registry-Check/1.0',
          },
        });

        if (!tokenRes.ok) {
          return {
            ok: false,
            registry,
            status: tokenRes.status,
            latencyMs: Date.now() - start,
            message: `Authentication rejected by ${registry} token service (HTTP ${tokenRes.status}). Check username and token scope.`,
          };
        }

        const tokenJson = (await tokenRes.json().catch(() => ({}))) as {
          token?: string;
          access_token?: string;
        };
        const bearerToken = tokenJson.token || tokenJson.access_token;
        if (!bearerToken) {
          return {
            ok: false,
            registry,
            status: tokenRes.status,
            latencyMs: Date.now() - start,
            message: `Token endpoint for ${registry} did not return a bearer token.`,
          };
        }

        const verifyRes = await fetchWithTimeout(pingUrl, {
          method: 'GET',
          headers: {
            Authorization: `Bearer ${bearerToken}`,
            'User-Agent': 'ShieldDeck-Registry-Check/1.0',
          },
        });

        if (verifyRes.ok) {
          return {
            ok: true,
            registry,
            status: verifyRes.status,
            latencyMs: Date.now() - start,
            message: `Authenticated with ${registry} as ${input.username} (${Date.now() - start}ms).`,
          };
        }

        return {
          ok: false,
          registry,
          status: verifyRes.status,
          latencyMs: Date.now() - start,
          message: `${registry} rejected bearer token on /v2/ (HTTP ${verifyRes.status}).`,
        };
      }

      // Fallback to Basic Auth directly on /v2/
      const basicRes = await fetchWithTimeout(pingUrl, {
        method: 'GET',
        headers: {
          Authorization: basicAuth,
          'User-Agent': 'ShieldDeck-Registry-Check/1.0',
        },
      });
      if (basicRes.ok) {
        return {
          ok: true,
          registry,
          status: basicRes.status,
          latencyMs: Date.now() - start,
          message: `Authenticated with ${registry} via Basic Auth (${Date.now() - start}ms).`,
        };
      }
      return {
        ok: false,
        registry,
        status: basicRes.status,
        latencyMs: Date.now() - start,
        message: `Authentication failed for ${registry} (HTTP ${basicRes.status}).`,
      };
    }

    return {
      ok: false,
      registry,
      status: pingRes.status,
      latencyMs: Date.now() - start,
      message: `Unexpected HTTP ${pingRes.status} response from ${registry}/v2/.`,
    };
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : 'Connection failed';
    return {
      ok: false,
      registry,
      status: null,
      latencyMs: Date.now() - start,
      message: maskSecrets(`Could not reach ${registry}: ${rawMsg}`, [input.secret]),
    };
  }
}
