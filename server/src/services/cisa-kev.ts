import fs from 'node:fs';
import path from 'node:path';
import { env } from '../config/env.js';
import { sqlite } from '../db/index.js';
import { getSetting, setSetting } from '../lib/settings-store.js';

const CISA_KEV_FEED_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const TWENTY_FOUR_HOURS_MS = 24 * 60 * 60 * 1000;
const FETCH_TIMEOUT_MS = 15_000;

export interface CisaKevEntry {
  cveId: string;
  dueDate: string | null;
  knownRansomware: boolean;
  dateAdded: string | null;
}

interface RawCisaKevFeed {
  catalogVersion?: string;
  dateReleased?: string;
  vulnerabilities?: Array<{
    cveID?: string;
    dueDate?: string;
    dateAdded?: string;
    knownRansomwareCampaignUse?: string;
  }>;
}

class CisaKevService {
  private entries = new Map<string, CisaKevEntry>();
  private updatedAt: string | null = null;
  private refreshing = false;
  private initialized = false;

  private get cachePath(): string {
    return path.join(env.dataDir, 'cisa-kev.json');
  }

  init(): void {
    if (this.initialized) return;
    this.initialized = true;

    this.loadFromDisk();

    const needsRefresh =
      this.entries.size === 0 ||
      !this.updatedAt ||
      Date.now() - Date.parse(this.updatedAt) >= TWENTY_FOUR_HOURS_MS;

    if (this.entries.size > 0) {
      this.syncDatabaseFlags();
    }

    if (needsRefresh) {
      void this.refreshInBackground();
    }

    const interval = setInterval(() => {
      void this.refreshInBackground();
    }, TWENTY_FOUR_HOURS_MS);
    interval.unref();
  }

  private loadFromDisk(): void {
    try {
      if (!fs.existsSync(this.cachePath)) return;
      const raw = fs.readFileSync(this.cachePath, 'utf8');
      const parsed = JSON.parse(raw) as RawCisaKevFeed;
      this.hydrateFromFeed(parsed);
      const savedTs = getSetting('cisa_kev_updated_at');
      if (savedTs) {
        this.updatedAt = savedTs;
      } else {
        this.updatedAt = new Date(
          fs.statSync(this.cachePath).mtimeMs,
        ).toISOString();
      }
      console.log(
        `[ShieldDeck] Loaded ${this.entries.size} CISA KEV entries from local cache.`,
      );
    } catch (err) {
      console.warn(
        '[ShieldDeck] Failed to read local CISA KEV cache (will refresh in background):',
        err instanceof Error ? err.message : err,
      );
    }
  }

  private hydrateFromFeed(feed: RawCisaKevFeed): number {
    const nextMap = new Map<string, CisaKevEntry>();
    for (const item of feed.vulnerabilities ?? []) {
      const cveId = item.cveID?.trim().toUpperCase();
      if (!cveId) continue;
      const ransomwareRaw = (item.knownRansomwareCampaignUse ?? '')
        .trim()
        .toLowerCase();
      nextMap.set(cveId, {
        cveId,
        dueDate: item.dueDate?.trim() || null,
        knownRansomware: ransomwareRaw === 'known',
        dateAdded: item.dateAdded?.trim() || null,
      });
    }
    this.entries = nextMap;
    return nextMap.size;
  }

  async refreshInBackground(): Promise<boolean> {
    if (this.refreshing) return false;
    this.refreshing = true;

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);

      let response: Response;
      try {
        response = await fetch(CISA_KEV_FEED_URL, {
          signal: controller.signal,
          headers: {
            Accept: 'application/json',
            'User-Agent': 'ShieldDeck-CISA-KEV-Sync/1.0',
          },
        });
      } finally {
        clearTimeout(timeout);
      }

      if (!response.ok) {
        console.warn(
          `[ShieldDeck] CISA KEV feed returned HTTP ${response.status}; keeping existing cache.`,
        );
        return false;
      }

      const rawText = await response.text();
      const parsed = JSON.parse(rawText) as RawCisaKevFeed;
      if (!Array.isArray(parsed.vulnerabilities) || parsed.vulnerabilities.length === 0) {
        console.warn('[ShieldDeck] CISA KEV payload was empty; keeping existing cache.');
        return false;
      }

      const count = this.hydrateFromFeed(parsed);
      const tmpPath = `${this.cachePath}.tmp`;
      fs.writeFileSync(tmpPath, rawText, 'utf8');
      fs.renameSync(tmpPath, this.cachePath);

      const now = new Date().toISOString();
      this.updatedAt = now;
      setSetting('cisa_kev_updated_at', now);

      this.syncDatabaseFlags();
      console.log(`[ShieldDeck] Synced ${count} CISA KEV entries to ${this.cachePath}.`);
      return true;
    } catch (err) {
      console.warn(
        '[ShieldDeck] CISA KEV background sync skipped (offline or timeout):',
        err instanceof Error ? err.message : err,
      );
      return false;
    } finally {
      this.refreshing = false;
    }
  }

  lookup(cveId: string): {
    isKev: boolean;
    kevDueDate: string | null;
    knownRansomware: boolean;
  } {
    const entry = this.entries.get(cveId.trim().toUpperCase());
    if (!entry) {
      return { isKev: false, kevDueDate: null, knownRansomware: false };
    }
    return {
      isKev: true,
      kevDueDate: entry.dueDate,
      knownRansomware: entry.knownRansomware,
    };
  }

  private demoCountOverride: number | null = null;

  seedDemoStatus(count: number, updatedAt: string): void {
    this.demoCountOverride = count;
    this.updatedAt = updatedAt;
  }

  getStatus(): { count: number; updatedAt: string | null } {
    return {
      count: this.demoCountOverride ?? this.entries.size,
      updatedAt: this.updatedAt ?? getSetting('cisa_kev_updated_at'),
    };
  }

  /**
   * Backfill KEV metadata for existing vulnerability rows in SQLite.
   */
  syncDatabaseFlags(): void {
    if (this.entries.size === 0) return;

    try {
      const distinctCves = sqlite
        .prepare("SELECT DISTINCT cve_id FROM vulnerabilities WHERE status = 'open'")
        .all() as Array<{ cve_id: string }>;

      const updateStmt = sqlite.prepare(
        `UPDATE vulnerabilities
         SET is_kev = ?, kev_due_date = ?, known_ransomware = ?
         WHERE cve_id = ?`,
      );

      const apply = sqlite.transaction(() => {
        for (const row of distinctCves) {
          const hit = this.entries.get(row.cve_id.trim().toUpperCase());
          if (hit) {
            updateStmt.run(
              1,
              hit.dueDate,
              hit.knownRansomware ? 1 : 0,
              row.cve_id,
            );
          }
        }
      });

      apply();
    } catch (err) {
      console.warn(
        '[ShieldDeck] Could not backfill CISA KEV flags in SQLite:',
        err instanceof Error ? err.message : err,
      );
    }
  }
}

export const cisaKevService = new CisaKevService();
