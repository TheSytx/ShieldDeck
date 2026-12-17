import cron, { type ScheduledTask } from 'node-cron';
import { eq } from 'drizzle-orm';
import { env } from '../config/env.js';
import { db } from '../db/index.js';
import { servers } from '../db/schema.js';
import { getBooleanSetting, getSetting } from '../lib/settings-store.js';
import { scanQueue } from './scan-queue.js';

export const DEFAULT_GLOBAL_CRON = '0 3 * * *';

class ScheduleManager {
  private tasks = new Map<string, ScheduledTask>();

  validateCron(expression: string): boolean {
    return cron.validate(expression.trim());
  }

  reload(): void {
    for (const task of this.tasks.values()) {
      task.stop();
    }
    this.tasks.clear();

    if (env.demoMode) {
      return;
    }

    // 1. Global schedule
    const globalEnabled = getBooleanSetting('global_schedule_enabled', false);
    const globalCron = getSetting('global_schedule_cron') || DEFAULT_GLOBAL_CRON;
    if (globalEnabled && cron.validate(globalCron)) {
      const task = cron.schedule(globalCron, () => {
        console.log(`[ShieldDeck] Triggering scheduled global scan (${globalCron})`);
        scanQueue.enqueueScanAll('scheduled');
      });
      this.tasks.set('global', task);
    }

    // 2. Per-server schedules
    const scheduledServers = db
      .select()
      .from(servers)
      .where(eq(servers.scheduleEnabled, true))
      .all();

    for (const srv of scheduledServers) {
      const expr = srv.scheduleCron?.trim();
      if (!expr || !cron.validate(expr)) continue;
      const task = cron.schedule(expr, () => {
        console.log(
          `[ShieldDeck] Triggering scheduled scan for "${srv.name}" (${expr})`,
        );
        try {
          scanQueue.enqueueServerScan(srv.id, 'scheduled');
        } catch (err) {
          console.error(
            `[ShieldDeck] Scheduled scan failed to enqueue for server #${srv.id}:`,
            err,
          );
        }
      });
      this.tasks.set(`server:${srv.id}`, task);
    }
  }
}

export const scheduleManager = new ScheduleManager();
