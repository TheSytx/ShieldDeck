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
import { DEFAULT_GLOBAL_CRON, scheduleManager } from '../services/scheduler.js';
import { ensureTrivyDbFresh, getTrivyVersion } from '../services/trivy-runner.js';

export const settingsRouter = Router();

const updateSettingsSchema = z.object({
  globalScheduleEnabled: z.boolean().optional(),
  globalScheduleCron: z.string().trim().optional(),
  retentionDays: z.coerce.number().int().min(7).max(365).optional(),
});

async function buildSettingsDto(): Promise<SettingsDto> {
  return {
    globalScheduleEnabled: getBooleanSetting('global_schedule_enabled', false),
    globalScheduleCron:
      getSetting('global_schedule_cron') || DEFAULT_GLOBAL_CRON,
    trivyDbUpdatedAt: getSetting('trivy_db_updated_at'),
    trivyVersion: await getTrivyVersion(),
    trivyCacheDir: env.trivyCacheDir,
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
