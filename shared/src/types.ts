import type {
  IgnoreStatus,
  NotificationChannelType,
  ScanStatus,
  ScanTrigger,
  ServerConnectionStatus,
  SeverityLevel,
  SshAuthType,
  TargetLayer,
  TargetScanStatus,
} from './severity.js';

export interface AuthStatusResponse {
  needsSetup: boolean;
  authenticated: boolean;
  demoMode?: boolean;
  user: {
    id: number;
    username: string;
  } | null;
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
  fixable: number;
  kev: number;
  total: number;
}

export interface AffectedPackage {
  pkgName: string;
  installedVersion: string;
  fixedVersion: string | null;
  pkgPath?: string | null;
}

export interface ServerDto {
  id: number;
  name: string;
  host: string;
  port: number;
  username: string;
  authType: SshAuthType;
  hasPassphrase: boolean;
  scanRoots: string;
  osName: string | null;
  osId: string | null;
  osVersion: string | null;
  activeKernel: string | null;
  unusedKernels: string[];
  rebootRequired: boolean;
  rebootRequiredPkgs: string[];
  hostKeyFingerprint: string | null;
  hostKeyAlgorithm: string | null;
  hostKeyVerifiedAt: string | null;
  hostKeyMismatch: boolean;
  hostKeyMismatchFingerprint: string | null;
  dockerAvailable: boolean;
  scheduleEnabled: boolean;
  scheduleCron: string | null;
  connectionStatus: ServerConnectionStatus;
  lastError: string | null;
  lastTestedAt: string | null;
  lastDiscoveredAt: string | null;
  lastScannedAt: string | null;
  createdAt: string;
  updatedAt: string;
  targetCount: number;
  pinnedTargetCount: number;
  updatesAvailableCount: number;
  counts: SeverityCounts;
}

export interface SshTestResult {
  ok: boolean;
  latencyMs: number;
  osName: string | null;
  osId: string | null;
  osVersion: string | null;
  kernel: string | null;
  dockerAvailable: boolean;
  dockerVersion: string | null;
  rebootRequired: boolean;
  rebootRequiredPkgs: string[];
  hostKeyFingerprint: string | null;
  hostKeyAlgorithm: string | null;
  hostKeyMismatch: boolean;
  expectedHostKeyFingerprint: string | null;
  message: string;
}

export interface TargetMetadata {
  containerName?: string;
  containerId?: string;
  image?: string;
  lockfile?: string;
  projectName?: string;
  osId?: string;
  osName?: string;
  osVersion?: string;
  packageManager?: 'dpkg' | 'apk' | 'rpm';
}

export interface TargetDto {
  id: number;
  serverId: number;
  serverName: string;
  serverOsId: string | null;
  type: TargetLayer;
  name: string;
  identifier: string;
  metadata: TargetMetadata;
  pinned: boolean;
  manual: boolean;
  lastScanStatus: TargetScanStatus | null;
  lastScanError: string | null;
  lastScannedAt: string | null;
  localDigest: string | null;
  remoteDigest: string | null;
  updateAvailable: boolean | null;
  updateCheckedAt: string | null;
  composeWorkDir: string | null;
  composeService: string | null;
  imageArch: string | null;
  createdAt: string;
  updatedAt: string;
  counts: SeverityCounts;
}

export interface DockerUpdateCheckSummary {
  checked: number;
  updatesAvailable: number;
  upToDate: number;
  skippedLocal: number;
  errors: number;
  checkedAt: string;
}

export interface RegistryCredentialDto {
  id: number;
  name: string;
  registry: string;
  username: string;
  hasSecret: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface RegistryTestResult {
  ok: boolean;
  registry: string;
  status: number | null;
  latencyMs: number;
  message: string;
}

export interface DiscoveryResult {
  serverId: number;
  discoveredAt: string;
  osFound: number;
  dockerFound: number;
  nodejsFound: number;
  dockerWarning: string | null;
  targets: TargetDto[];
}

export interface ScanDto {
  id: number;
  serverId: number;
  serverName: string;
  targetId: number | null;
  targetName: string | null;
  batchId: string | null;
  trigger: ScanTrigger;
  status: ScanStatus;
  progress: number;
  currentStep: string | null;
  targetsTotal: number;
  targetsCompleted: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  fixableCount: number;
  newCount: number;
  fixedCount: number;
  durationMs: number | null;
  errorMessage: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  createdAt: string;
}

export interface ScanDetailDto extends ScanDto {
  logsText: string;
}

export interface QueueStatusDto {
  activeScanId: number | null;
  activeServerName: string | null;
  queuedCount: number;
  queuedScanIds: number[];
}

export interface VulnerabilityIgnoreDto {
  id: number;
  cveId: string;
  pkgName: string | null;
  serverId: number | null;
  targetId: number | null;
  status: IgnoreStatus;
  reason: string;
  createdBy: string;
  createdAt: string;
}

export interface VulnerabilityDto {
  id: number;
  fingerprint: string;
  serverId: number;
  serverName: string;
  serverOsId: string | null;
  targetId: number;
  targetName: string;
  targetIdentifier: string;
  targetMetadata: TargetMetadata;
  targetComposeWorkDir: string | null;
  targetComposeService: string | null;
  targetUpdateAvailable: boolean | null;
  targetLocalDigest: string | null;
  targetRemoteDigest: string | null;
  lastScanId: number | null;
  layer: TargetLayer;
  cveId: string;
  pkgName: string;
  pkgPath: string | null;
  installedVersion: string;
  fixedVersion: string | null;
  affectedPackages: AffectedPackage[];
  isFixable: boolean;
  isKev: boolean;
  kevDueDate: string | null;
  knownRansomware: boolean;
  severity: SeverityLevel;
  cvssScore: number | null;
  cvssVector: string | null;
  title: string | null;
  description: string | null;
  primaryUrl: string | null;
  references: string[];
  publishedDate: string | null;
  status: 'open' | 'fixed';
  firstSeenAt: string;
  lastSeenAt: string;
  fixedAt: string | null;
  ignore: VulnerabilityIgnoreDto | null;
}

export interface VulnerabilityListResponse {
  items: VulnerabilityDto[];
  total: number;
  page: number;
  pageSize: number;
  summary: SeverityCounts;
  ignoredCount: number;
  completedScans: number;
}

export interface DashboardResponse {
  summary: {
    serversTotal: number;
    serversOnline: number;
    pinnedTargets: number;
    pinnedByLayer: {
      os: number;
      docker: number;
      nodejs: number;
    };
    scansTotal: number;
    counts: SeverityCounts;
    kevCount: number;
    ignoredCount: number;
  };
  queue: QueueStatusDto;
  recentScans: ScanDto[];
  topCritical: VulnerabilityDto[];
  serverHealth: Array<{
    id: number;
    name: string;
    host: string;
    osName: string | null;
    activeKernel: string | null;
    unusedKernels: string[];
    rebootRequired: boolean;
    rebootRequiredPkgs: string[];
    hostKeyMismatch: boolean;
    hostKeyFingerprint: string | null;
    hostKeyMismatchFingerprint: string | null;
    connectionStatus: ServerConnectionStatus;
    lastScannedAt: string | null;
    pinnedTargets: number;
    counts: SeverityCounts;
  }>;
}

export interface AnalyticsResponse {
  rangeDays: number;
  completedScans: number;
  severityBreakdown: SeverityCounts;
  layerBreakdown: Array<{
    layer: TargetLayer;
    critical: number;
    high: number;
    medium: number;
    low: number;
    unknown: number;
    total: number;
  }>;
  trend: Array<{
    date: string;
    critical: number;
    high: number;
    medium: number;
    low: number;
    fixable: number;
    total: number;
  }>;
  riskiestServers: Array<{
    serverId: number;
    serverName: string;
    host: string;
    osName: string | null;
    critical: number;
    high: number;
    medium: number;
    low: number;
    fixable: number;
    total: number;
    riskScore: number;
  }>;
  topVulnerableTargets: Array<{
    targetId: number;
    targetName: string;
    serverName: string;
    layer: TargetLayer;
    critical: number;
    high: number;
    medium: number;
    low: number;
    fixable: number;
    total: number;
  }>;
}

export interface NotificationChannelDto {
  id: number;
  name: string;
  type: NotificationChannelType;
  enabled: boolean;
  minSeverity: 'CRITICAL' | 'HIGH';
  fixableOnly: boolean;
  newOnly: boolean;
  maskedTarget: string;
  lastSentAt: string | null;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface SettingsDto {
  globalScheduleEnabled: boolean;
  globalScheduleCron: string;
  ignoreUnfixedCves: boolean;
  trivyDbUpdatedAt: string | null;
  trivyVersion: string | null;
  trivyCacheDir: string;
  cisaKevUpdatedAt: string | null;
  cisaKevCount: number;
  retentionDays: number;
}

export interface VersionInfoDto {
  currentVersion: string;
  latestVersion: string | null;
  updateAvailable: boolean;
  releaseUrl: string | null;
  publishedAt: string | null;
  checkedAt: string | null;
  disabled: boolean;
}

export type SseEventType =
  | 'connected'
  | 'queue:updated'
  | 'scan:updated'
  | 'scan:log'
  | 'scan:completed';

export interface SseScanLogEvent {
  scanId: number;
  line: string;
  timestamp: string;
}

export interface SseScanUpdateEvent {
  scan: ScanDto;
}
