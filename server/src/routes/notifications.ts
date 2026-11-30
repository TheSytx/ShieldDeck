import { desc, eq } from 'drizzle-orm';
import { Router } from 'express';
import { z } from 'zod';
import type {
  NotificationChannelDto,
  NotificationChannelType,
} from '@shielddeck/shared';
import { db } from '../db/index.js';
import { notificationChannels } from '../db/schema.js';
import { decryptSecret, encryptSecret } from '../lib/crypto.js';
import { HttpError } from '../middleware/error-handler.js';
import {
  maskNotificationTarget,
  sendTestNotification,
  type NotificationConfig,
} from '../services/notifier.js';

export const notificationsRouter = Router();

const channelSchema = z.object({
  name: z.string().trim().min(1, 'Channel name is required').max(80),
  type: z.enum(['discord', 'telegram', 'webhook']),
  enabled: z.boolean().default(true),
  minSeverity: z.enum(['CRITICAL', 'HIGH']).default('HIGH'),
  fixableOnly: z.boolean().default(true),
  newOnly: z.boolean().default(true),
  webhookUrl: z.string().trim().optional(),
  botToken: z.string().trim().optional(),
  chatId: z.string().trim().optional(),
  secretHeader: z.string().trim().optional(),
});

const updateChannelSchema = channelSchema.partial();

function toDto(row: typeof notificationChannels.$inferSelect): NotificationChannelDto {
  let maskedTarget = 'Encrypted endpoint';
  try {
    const cfg = JSON.parse(decryptSecret(row.encryptedConfig)) as NotificationConfig;
    maskedTarget = maskNotificationTarget(row.type as NotificationChannelType, cfg);
  } catch {
    maskedTarget = 'Invalid encrypted configuration';
  }

  return {
    id: row.id,
    name: row.name,
    type: row.type as NotificationChannelType,
    enabled: row.enabled,
    minSeverity: row.minSeverity === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
    fixableOnly: row.fixableOnly,
    newOnly: row.newOnly,
    maskedTarget,
    lastSentAt: row.lastSentAt ?? null,
    lastError: row.lastError ?? null,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

function validateChannelConfig(
  type: NotificationChannelType,
  input: {
    webhookUrl?: string;
    botToken?: string;
    chatId?: string;
    secretHeader?: string;
  },
): NotificationConfig {
  if (type === 'telegram') {
    if (!input.botToken || !input.chatId) {
      throw new HttpError(400, 'Telegram channels require both botToken and chatId');
    }
    return { botToken: input.botToken, chatId: input.chatId };
  }
  if (!input.webhookUrl || !/^https?:\/\//i.test(input.webhookUrl)) {
    throw new HttpError(400, 'A valid http(s) webhookUrl is required');
  }
  return {
    webhookUrl: input.webhookUrl,
    secretHeader: input.secretHeader || undefined,
  };
}

notificationsRouter.get('/', (_req, res) => {
  const rows = db
    .select()
    .from(notificationChannels)
    .orderBy(desc(notificationChannels.createdAt))
    .all();
  res.json({ channels: rows.map(toDto) });
});

notificationsRouter.post('/', (req, res, next) => {
  try {
    const parsed = channelSchema.parse(req.body);
    const config = validateChannelConfig(parsed.type, parsed);
    const now = new Date().toISOString();

    const created = db
      .insert(notificationChannels)
      .values({
        name: parsed.name,
        type: parsed.type,
        encryptedConfig: encryptSecret(JSON.stringify(config)),
        enabled: parsed.enabled,
        minSeverity: parsed.minSeverity,
        fixableOnly: parsed.fixableOnly,
        newOnly: parsed.newOnly,
        createdAt: now,
        updatedAt: now,
      })
      .returning()
      .get();

    res.status(201).json({ channel: toDto(created) });
  } catch (err) {
    next(err);
  }
});

notificationsRouter.put('/:id', (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existing = db
      .select()
      .from(notificationChannels)
      .where(eq(notificationChannels.id, id))
      .get();
    if (!existing) {
      throw new HttpError(404, 'Notification channel not found');
    }

    const parsed = updateChannelSchema.parse(req.body);
    const nextType = (parsed.type ?? existing.type) as NotificationChannelType;

    let encryptedConfig = existing.encryptedConfig;
    const hasConfigUpdate = Boolean(
      parsed.webhookUrl || parsed.botToken || parsed.chatId || parsed.secretHeader,
    );
    if (hasConfigUpdate) {
      const prevCfg = JSON.parse(
        decryptSecret(existing.encryptedConfig),
      ) as NotificationConfig;
      const merged = validateChannelConfig(nextType, {
        webhookUrl: parsed.webhookUrl ?? prevCfg.webhookUrl,
        botToken: parsed.botToken ?? prevCfg.botToken,
        chatId: parsed.chatId ?? prevCfg.chatId,
        secretHeader: parsed.secretHeader ?? prevCfg.secretHeader,
      });
      encryptedConfig = encryptSecret(JSON.stringify(merged));
    }

    const now = new Date().toISOString();
    const updated = db
      .update(notificationChannels)
      .set({
        name: parsed.name ?? existing.name,
        type: nextType,
        encryptedConfig,
        enabled: parsed.enabled ?? existing.enabled,
        minSeverity: parsed.minSeverity ?? existing.minSeverity,
        fixableOnly: parsed.fixableOnly ?? existing.fixableOnly,
        newOnly: parsed.newOnly ?? existing.newOnly,
        updatedAt: now,
      })
      .where(eq(notificationChannels.id, id))
      .returning()
      .get();

    res.json({ channel: toDto(updated) });
  } catch (err) {
    next(err);
  }
});

notificationsRouter.delete('/:id', (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existing = db
      .select()
      .from(notificationChannels)
      .where(eq(notificationChannels.id, id))
      .get();
    if (!existing) {
      throw new HttpError(404, 'Notification channel not found');
    }
    db.delete(notificationChannels)
      .where(eq(notificationChannels.id, id))
      .run();
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

notificationsRouter.post('/:id/test', async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    await sendTestNotification(id);
    res.json({ ok: true, message: 'Test notification delivered successfully' });
  } catch (err) {
    next(err);
  }
});
