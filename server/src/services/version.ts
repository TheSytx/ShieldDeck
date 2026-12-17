import type { VersionInfoDto } from '@shielddeck/shared';
import { env } from '../config/env.js';
import { versionCache } from '../lib/cache.js';

const CACHE_KEY = 'shielddeck-latest-version';

function compareSemver(a: string, b: string): number {
  const clean = (v: string) =>
    v
      .replace(/^v/i, '')
      .split('-')[0]
      .split('.')
      .map((n) => Number.parseInt(n, 10) || 0);
  const pa = clean(a);
  const pb = clean(b);
  for (let i = 0; i < 3; i += 1) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

export async function getVersionInfo(forceRefresh = false): Promise<VersionInfoDto> {
  if (env.disableUpdateCheck || env.demoMode) {
    return {
      currentVersion: env.appVersion,
      latestVersion: env.demoMode ? env.appVersion : null,
      updateAvailable: false,
      releaseUrl: null,
      publishedAt: null,
      checkedAt: env.demoMode ? new Date().toISOString() : null,
      disabled: true,
    };
  }

  if (!forceRefresh) {
    const cached = versionCache.get(CACHE_KEY) as VersionInfoDto | undefined;
    if (cached) {
      return cached;
    }
  }

  const checkedAt = new Date().toISOString();
  try {
    const response = await fetch(
      `https://api.github.com/repos/${env.githubRepo}/releases/latest`,
      {
        headers: {
          Accept: 'application/vnd.github+json',
          'User-Agent': `ShieldDeck/${env.appVersion}`,
        },
        signal: AbortSignal.timeout(8000),
      },
    );

    if (!response.ok) {
      const fallback: VersionInfoDto = {
        currentVersion: env.appVersion,
        latestVersion: null,
        updateAvailable: false,
        releaseUrl: `https://github.com/${env.githubRepo}/releases`,
        publishedAt: null,
        checkedAt,
        disabled: false,
      };
      versionCache.set(CACHE_KEY, fallback as unknown as Record<string, unknown>);
      return fallback;
    }

    const data = (await response.json()) as {
      tag_name?: string;
      html_url?: string;
      published_at?: string;
    };

    const latestVersion = data.tag_name?.replace(/^v/i, '') ?? null;
    const updateAvailable = Boolean(
      latestVersion && compareSemver(latestVersion, env.appVersion) > 0,
    );

    const result: VersionInfoDto = {
      currentVersion: env.appVersion,
      latestVersion,
      updateAvailable,
      releaseUrl:
        data.html_url ?? `https://github.com/${env.githubRepo}/releases`,
      publishedAt: data.published_at ?? null,
      checkedAt,
      disabled: false,
    };

    versionCache.set(CACHE_KEY, result as unknown as Record<string, unknown>);
    return result;
  } catch {
    return {
      currentVersion: env.appVersion,
      latestVersion: null,
      updateAvailable: false,
      releaseUrl: `https://github.com/${env.githubRepo}/releases`,
      publishedAt: null,
      checkedAt,
      disabled: false,
    };
  }
}
