import { Router } from 'express';
import { z } from 'zod';
import type { SettingsDto } from '@shielddeck/shared';
import { env } from '../config/env.js';
import {
  getBooleanSetting,
  getNumberSetting,
  getSetting,
  setSetting,
} from '../lib/settings-store.js';
import { HttpError } from '../middleware/error-handler.js';
import { cisaKevService } from '../services/cisa-kev.js';
import { DEFAULT_GLOBAL_CRON, scheduleManager } from '../services/scheduler.js';
import { ensureTrivyDbFresh, getTrivyVersion } from '../services/trivy-runner.js';

export const settingsRouter = Router();

const updateSettingsSchema = z.object({
  globalScheduleEnabled: z.boolean().optional(),
  globalScheduleCron: z.string().trim().optional(),
  ignoreUnfixedCves: z.boolean().optional(),
  retentionDays: z.coerce.number().int().min(7).max(365).optional(),
});

async function buildSettingsDto(): Promise<SettingsDto> {
  const kevStatus = cisaKevService.getStatus();
  return {
    globalScheduleEnabled: getBooleanSetting('global_schedule_enabled', false),
    globalScheduleCron:
      getSetting('global_schedule_cron') || DEFAULT_GLOBAL_CRON,
    ignoreUnfixedCves: getBooleanSetting('ignore_unfixed_cves', true),
    trivyDbUpdatedAt: getSetting('trivy_db_updated_at'),
    trivyVersion: env.demoMode ? '0.60.0 (demo)' : await getTrivyVersion(),
    trivyCacheDir: env.trivyCacheDir,
    cisaKevUpdatedAt: kevStatus.updatedAt,
    cisaKevCount: kevStatus.count,
    retentionDays: getNumberSetting('retention_days', 90),
  };
}

settingsRouter.get('/', async (_req, res, next) => {
  try {
    res.json(await buildSettingsDto());
  } catch (err) {
    next(err);
  }
});

settingsRouter.put('/', async (req, res, next) => {
  try {
    const parsed = updateSettingsSchema.parse(req.body);

    if (parsed.globalScheduleCron !== undefined) {
      if (!scheduleManager.validateCron(parsed.globalScheduleCron)) {
        throw new HttpError(400, 'Invalid cron expression');
      }
      setSetting('global_schedule_cron', parsed.globalScheduleCron);
    }

    if (parsed.globalScheduleEnabled !== undefined) {
      setSetting(
        'global_schedule_enabled',
        parsed.globalScheduleEnabled ? 'true' : 'false',
      );
    }

    if (parsed.ignoreUnfixedCves !== undefined) {
      setSetting(
        'ignore_unfixed_cves',
        parsed.ignoreUnfixedCves ? 'true' : 'false',
      );
    }

    if (parsed.retentionDays !== undefined) {
      setSetting('retention_days', String(parsed.retentionDays));
    }

    scheduleManager.reload();
    res.json(await buildSettingsDto());
  } catch (err) {
    next(err);
  }
});

settingsRouter.post('/refresh-trivy-db', async (_req, res, next) => {
  try {
    await ensureTrivyDbFresh(undefined, true);
    res.json({
      ok: true,
      settings: await buildSettingsDto(),
    });
  } catch (err) {
    next(err);
  }
});
