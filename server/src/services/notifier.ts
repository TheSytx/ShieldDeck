import { eq } from 'drizzle-orm';
import type { NotificationChannelType, SeverityLevel } from '@shielddeck/shared';
import { db } from '../db/index.js';
import { notificationChannels } from '../db/schema.js';
import { decryptSecret } from '../lib/crypto.js';

export interface NotificationConfig {
  webhookUrl?: string;
  botToken?: string;
  chatId?: string;
  secretHeader?: string;
}

export interface AlertVulnerability {
  cveId: string;
  pkgName: string;
  installedVersion: string;
  fixedVersion: string | null;
  severity: SeverityLevel;
  targetName: string;
  layer: string;
  isFixable: boolean;
}

export interface ScanAlertPayload {
  serverName: string;
  scanId: number;
  newFindings: AlertVulnerability[];
}

export function maskNotificationTarget(
  type: NotificationChannelType,
  config: NotificationConfig,
): string {
  if (type === 'telegram') {
    const chat = config.chatId ?? 'unknown';
    return `Telegram chat ${chat}`;
  }
  const rawUrl = config.webhookUrl ?? '';
  try {
    const parsed = new URL(rawUrl);
    const tail = parsed.pathname.slice(-8);
    return `${parsed.origin}/...${tail}`;
  } catch {
    return 'Configured webhook';
  }
}

async function sendDiscord(
  webhookUrl: string,
  title: string,
  summaryLines: string[],
  colorHex: number,
): Promise<void> {
  const response = await fetch(webhookUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      username: 'ShieldDeck',
      embeds: [
        {
          title,
          description: summaryLines.join('\n').slice(0, 3900),
          color: colorHex,
          timestamp: new Date().toISOString(),
          footer: { text: 'ShieldDeck Security Monitor' },
        },
      ],
    }),
  });

  if (!response.ok) {
    throw new Error(`Discord webhook returned HTTP ${response.status}`);
  }
}

async function sendTelegram(
  botToken: string,
  chatId: string,
  title: string,
  summaryLines: string[],
): Promise<void> {
  const url = `https://api.telegram.org/bot${encodeURIComponent(botToken)}/sendMessage`;
  const text = `*${title}*\n\n${summaryLines.join('\n')}`.slice(0, 4000);
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      chat_id: chatId,
      text,
      parse_mode: 'Markdown',
      disable_web_page_preview: true,
    }),
  });

  if (!response.ok) {
    throw new Error(`Telegram API returned HTTP ${response.status}`);
  }
}

async function sendGenericWebhook(
  webhookUrl: string,
  secretHeader: string | undefined,
  body: Record<string, unknown>,
): Promise<void> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'User-Agent': 'ShieldDeck/1.0',
  };
  if (secretHeader) {
    headers['X-ShieldDeck-Secret'] = secretHeader;
  }

  const response = await fetch(webhookUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
  });

  if (!response.ok) {
    throw new Error(`Webhook endpoint returned HTTP ${response.status}`);
  }
}

async function deliverToChannel(
  type: NotificationChannelType,
  config: NotificationConfig,
  title: string,
  summaryLines: string[],
  rawPayload: Record<string, unknown>,
  colorHex: number,
): Promise<void> {
  if (type === 'discord') {
    if (!config.webhookUrl) throw new Error('Missing Discord webhook URL');
    await sendDiscord(config.webhookUrl, title, summaryLines, colorHex);
    return;
  }
  if (type === 'telegram') {
    if (!config.botToken || !config.chatId) {
      throw new Error('Missing Telegram bot token or chat ID');
    }
    await sendTelegram(config.botToken, config.chatId, title, summaryLines);
    return;
  }
  if (!config.webhookUrl) throw new Error('Missing generic webhook URL');
  await sendGenericWebhook(config.webhookUrl, config.secretHeader, rawPayload);
}

export async function dispatchScanAlerts(payload: ScanAlertPayload): Promise<void> {
  if (payload.newFindings.length === 0) return;

  const channels = db
    .select()
    .from(notificationChannels)
    .where(eq(notificationChannels.enabled, true))
    .all();

  if (channels.length === 0) return;

  for (const channel of channels) {
    const allowedSeverities =
      channel.minSeverity === 'CRITICAL'
        ? new Set<SeverityLevel>(['CRITICAL'])
        : new Set<SeverityLevel>(['CRITICAL', 'HIGH']);

    const matching = payload.newFindings.filter((item) => {
      if (!allowedSeverities.has(item.severity)) return false;
      if (channel.fixableOnly && !item.isFixable) return false;
      return true;
    });

    if (matching.length === 0) continue;

    const critCount = matching.filter((m) => m.severity === 'CRITICAL').length;
    const highCount = matching.filter((m) => m.severity === 'HIGH').length;
    const title = `ShieldDeck Alert: ${matching.length} new CVE(s) on ${payload.serverName}`;
    const lines = [
      `Server: \`${payload.serverName}\` · Scan #${payload.scanId}`,
      `Critical: **${critCount}** · High: **${highCount}**`,
      '',
      ...matching.slice(0, 10).map(
        (m) =>
          `• [${m.severity}] \`${m.cveId}\` in \`${m.pkgName}\` (${m.installedVersion} → ${m.fixedVersion ?? 'no fix'}) · ${m.targetName}`,
      ),
    ];
    if (matching.length > 10) {
      lines.push(`...and ${matching.length - 10} more findings.`);
    }

    const now = new Date().toISOString();
    try {
      const config = JSON.parse(
        decryptSecret(channel.encryptedConfig),
      ) as NotificationConfig;
      await deliverToChannel(
        channel.type as NotificationChannelType,
        config,
        title,
        lines,
        {
          event: 'vulnerabilities.detected',
          server: payload.serverName,
          scanId: payload.scanId,
          counts: { critical: critCount, high: highCount, total: matching.length },
          findings: matching.slice(0, 25),
          timestamp: now,
        },
        critCount > 0 ? 0xef4444 : 0xf97316,
      );

      db.update(notificationChannels)
        .set({ lastSentAt: now, lastError: null, updatedAt: now })
        .where(eq(notificationChannels.id, channel.id))
        .run();
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Notification delivery failed';
      db.update(notificationChannels)
        .set({ lastError: message, updatedAt: now })
        .where(eq(notificationChannels.id, channel.id))
        .run();
    }
  }
}

export async function dispatchHostKeyMismatchAlert(payload: {
  serverName: string;
  host: string;
  port: number;
  expectedFingerprint: string;
  receivedFingerprint: string;
  algorithm: string;
  context: 'scan' | 'discover' | 'test';
}): Promise<void> {
  const channels = db
    .select()
    .from(notificationChannels)
    .where(eq(notificationChannels.enabled, true))
    .all();

  if (channels.length === 0) return;

  const now = new Date().toISOString();
  const title = `SECURITY ALERT: SSH Host Key Mismatch on ${payload.serverName}`;
  const lines = [
    `Host: \`${payload.host}:${payload.port}\` · Context: **${payload.context}**`,
    `Algorithm: \`${payload.algorithm}\``,
    `Expected: \`${payload.expectedFingerprint}\``,
    `Received: \`${payload.receivedFingerprint}\``,
    '',
    'Connection was blocked by ShieldDeck TOFU verification. Verify whether the host was reinstalled or investigate a potential MITM attack.',
  ];

  for (const channel of channels) {
    try {
      const config = JSON.parse(
        decryptSecret(channel.encryptedConfig),
      ) as NotificationConfig;
      await deliverToChannel(
        channel.type as NotificationChannelType,
        config,
        title,
        lines,
        {
          event: 'ssh.host_key_mismatch',
          severity: 'CRITICAL',
          server: payload.serverName,
          host: payload.host,
          port: payload.port,
          expectedFingerprint: payload.expectedFingerprint,
          receivedFingerprint: payload.receivedFingerprint,
          algorithm: payload.algorithm,
          context: payload.context,
          timestamp: now,
        },
        0xef4444,
      );

      db.update(notificationChannels)
        .set({ lastSentAt: now, lastError: null, updatedAt: now })
        .where(eq(notificationChannels.id, channel.id))
        .run();
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Notification delivery failed';
      db.update(notificationChannels)
        .set({ lastError: message, updatedAt: now })
        .where(eq(notificationChannels.id, channel.id))
        .run();
    }
  }
}

export async function sendTestNotification(channelId: number): Promise<void> {
  const channel = db
    .select()
    .from(notificationChannels)
    .where(eq(notificationChannels.id, channelId))
    .get();

  if (!channel) {
    throw new Error('Notification channel not found');
  }

  const config = JSON.parse(
    decryptSecret(channel.encryptedConfig),
  ) as NotificationConfig;

  const now = new Date().toISOString();
  const title = 'ShieldDeck Test Notification';
  const lines = [
    `Channel \`${channel.name}\` is configured and reachable.`,
    `Minimum severity: **${channel.minSeverity}** · Fixable only: **${channel.fixableOnly ? 'Yes' : 'No'}**`,
  ];

  try {
    await deliverToChannel(
      channel.type as NotificationChannelType,
      config,
      title,
      lines,
      {
        event: 'notification.test',
        channel: channel.name,
        timestamp: now,
      },
      0x10b981,
    );

    db.update(notificationChannels)
      .set({ lastSentAt: now, lastError: null, updatedAt: now })
      .where(eq(notificationChannels.id, channel.id))
      .run();
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Test notification failed';
    db.update(notificationChannels)
      .set({ lastError: message, updatedAt: now })
      .where(eq(notificationChannels.id, channel.id))
      .run();
    throw new Error(message);
  }
}
