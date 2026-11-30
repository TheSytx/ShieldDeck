export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';

export type TargetLayer = 'os' | 'docker' | 'nodejs';

export type ScanStatus =
  | 'queued'
  | 'running'
  | 'completed'
  | 'completed_with_warnings'
  | 'failed'
  | 'cancelled';

export type ScanTrigger = 'manual' | 'scheduled' | 'scan-all';

export type TargetScanStatus = 'clean' | 'vulnerable' | 'warning' | 'failed';

export type ServerConnectionStatus = 'online' | 'offline' | 'unknown';

export type SshAuthType = 'key' | 'password';

export type IgnoreStatus = 'ignored' | 'acknowledged';

export type NotificationChannelType = 'discord' | 'telegram' | 'webhook';

export const SEVERITY_ORDER: readonly SeverityLevel[] = [
  'CRITICAL',
  'HIGH',
  'MEDIUM',
  'LOW',
  'UNKNOWN',
] as const;

export const SEVERITY_WEIGHT: Record<SeverityLevel, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  UNKNOWN: 1,
};

export function normalizeSeverity(input?: string | null): SeverityLevel {
  const upper = (input ?? '').trim().toUpperCase();
  if (upper === 'CRITICAL') return 'CRITICAL';
  if (upper === 'HIGH') return 'HIGH';
  if (upper === 'MEDIUM') return 'MEDIUM';
  if (upper === 'LOW') return 'LOW';
  return 'UNKNOWN';
}
