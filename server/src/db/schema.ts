import {
  index,
  integer,
  real,
  sqliteTable,
  text,
  uniqueIndex,
} from 'drizzle-orm/sqlite-core';

export const users = sqliteTable('users', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  username: text('username').notNull().unique(),
  passwordHash: text('password_hash').notNull(),
  createdAt: text('created_at').notNull(),
});

export const sessions = sqliteTable(
  'sessions',
  {
    id: text('id').primaryKey(),
    userId: integer('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    expiresAt: text('expires_at').notNull(),
    createdAt: text('created_at').notNull(),
  },
  (table) => [index('idx_sessions_user_id').on(table.userId)],
);

export const servers = sqliteTable('servers', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  name: text('name').notNull().unique(),
  host: text('host').notNull(),
  port: integer('port').notNull().default(22),
  username: text('username').notNull(),
  authType: text('auth_type').notNull(),
  encryptedCredential: text('encrypted_credential').notNull(),
  encryptedPassphrase: text('encrypted_passphrase'),
  scanRoots: text('scan_roots').notNull().default('/srv,/opt,/home,/root,/var/www'),
  osName: text('os_name'),
  osId: text('os_id'),
  osVersion: text('os_version'),
  activeKernel: text('active_kernel'),
  unusedKernelsJson: text('unused_kernels_json').notNull().default('[]'),
  rebootRequired: integer('reboot_required', { mode: 'boolean' })
    .notNull()
    .default(false),
  rebootRequiredPkgsJson: text('reboot_required_pkgs_json')
    .notNull()
    .default('[]'),
  hostKeyFingerprint: text('host_key_fingerprint'),
  hostKeyAlgorithm: text('host_key_algorithm'),
  hostKeyVerifiedAt: text('host_key_verified_at'),
  hostKeyMismatch: integer('host_key_mismatch', { mode: 'boolean' })
    .notNull()
    .default(false),
  hostKeyMismatchFingerprint: text('host_key_mismatch_fingerprint'),
  dockerAvailable: integer('docker_available', { mode: 'boolean' })
    .notNull()
    .default(false),
  scheduleEnabled: integer('schedule_enabled', { mode: 'boolean' })
    .notNull()
    .default(false),
  scheduleCron: text('schedule_cron'),
  connectionStatus: text('connection_status').notNull().default('unknown'),
  lastError: text('last_error'),
  lastTestedAt: text('last_tested_at'),
  lastDiscoveredAt: text('last_discovered_at'),
  lastScannedAt: text('last_scanned_at'),
  createdAt: text('created_at').notNull(),
  updatedAt: text('updated_at').notNull(),
});

export const targets = sqliteTable(
  'targets',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    serverId: integer('server_id')
      .notNull()
      .references(() => servers.id, { onDelete: 'cascade' }),
    type: text('type').notNull(),
    name: text('name').notNull(),
    identifier: text('identifier').notNull(),
    metadataJson: text('metadata_json').notNull().default('{}'),
    pinned: integer('pinned', { mode: 'boolean' }).notNull().default(true),
    manual: integer('manual', { mode: 'boolean' }).notNull().default(false),
    lastScanStatus: text('last_scan_status'),
    lastScanError: text('last_scan_error'),
    lastScannedAt: text('last_scanned_at'),
    localDigest: text('local_digest'),
    remoteDigest: text('remote_digest'),
    updateAvailable: integer('update_available', { mode: 'boolean' }),
    updateCheckedAt: text('update_checked_at'),
    composeWorkDir: text('compose_work_dir'),
    composeService: text('compose_service'),
    imageArch: text('image_arch'),
    createdAt: text('created_at').notNull(),
    updatedAt: text('updated_at').notNull(),
  },
  (table) => [
    uniqueIndex('idx_targets_server_type_ident').on(
      table.serverId,
      table.type,
      table.identifier,
    ),
    index('idx_targets_server_id').on(table.serverId),
    index('idx_targets_pinned').on(table.pinned),
  ],
);

export const scans = sqliteTable(
  'scans',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    serverId: integer('server_id')
      .notNull()
      .references(() => servers.id, { onDelete: 'cascade' }),
    targetId: integer('target_id').references(() => targets.id, {
      onDelete: 'set null',
    }),
    batchId: text('batch_id'),
    trigger: text('trigger').notNull().default('manual'),
    status: text('status').notNull().default('queued'),
    progress: integer('progress').notNull().default(0),
    currentStep: text('current_step'),
    targetsTotal: integer('targets_total').notNull().default(0),
    targetsCompleted: integer('targets_completed').notNull().default(0),
    criticalCount: integer('critical_count').notNull().default(0),
    highCount: integer('high_count').notNull().default(0),
    mediumCount: integer('medium_count').notNull().default(0),
    lowCount: integer('low_count').notNull().default(0),
    fixableCount: integer('fixable_count').notNull().default(0),
    newCount: integer('new_count').notNull().default(0),
    fixedCount: integer('fixed_count').notNull().default(0),
    durationMs: integer('duration_ms'),
    errorMessage: text('error_message'),
    logsText: text('logs_text').notNull().default(''),
    startedAt: text('started_at'),
    finishedAt: text('finished_at'),
    createdAt: text('created_at').notNull(),
  },
  (table) => [
    index('idx_scans_server_id').on(table.serverId),
    index('idx_scans_status').on(table.status),
    index('idx_scans_created_at').on(table.createdAt),
  ],
);

export const vulnerabilities = sqliteTable(
  'vulnerabilities',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    fingerprint: text('fingerprint').notNull().unique(),
    serverId: integer('server_id')
      .notNull()
      .references(() => servers.id, { onDelete: 'cascade' }),
    targetId: integer('target_id')
      .notNull()
      .references(() => targets.id, { onDelete: 'cascade' }),
    lastScanId: integer('last_scan_id').references(() => scans.id, {
      onDelete: 'set null',
    }),
    layer: text('layer').notNull(),
    cveId: text('cve_id').notNull(),
    pkgName: text('pkg_name').notNull(),
    pkgPath: text('pkg_path'),
    installedVersion: text('installed_version').notNull(),
    fixedVersion: text('fixed_version'),
    affectedPackagesJson: text('affected_packages_json').notNull().default('[]'),
    isFixable: integer('is_fixable', { mode: 'boolean' })
      .notNull()
      .default(false),
    isKev: integer('is_kev', { mode: 'boolean' }).notNull().default(false),
    kevDueDate: text('kev_due_date'),
    knownRansomware: integer('known_ransomware', { mode: 'boolean' })
      .notNull()
      .default(false),
    severity: text('severity').notNull(),
    cvssScore: real('cvss_score'),
    cvssVector: text('cvss_vector'),
    title: text('title'),
    description: text('description'),
    primaryUrl: text('primary_url'),
    referencesJson: text('references_json').notNull().default('[]'),
    publishedDate: text('published_date'),
    status: text('status').notNull().default('open'),
    firstSeenAt: text('first_seen_at').notNull(),
    lastSeenAt: text('last_seen_at').notNull(),
    fixedAt: text('fixed_at'),
  },
  (table) => [
    index('idx_vuln_server_status').on(table.serverId, table.status),
    index('idx_vuln_target_status').on(table.targetId, table.status),
    index('idx_vuln_severity_fixable').on(table.severity, table.isFixable),
    index('idx_vuln_status_severity').on(table.status, table.severity),
    index('idx_vuln_status_fixable').on(table.status, table.isFixable),
    index('idx_vuln_status_kev').on(table.status, table.isKev),
    index('idx_vuln_status_layer').on(table.status, table.layer),
    index('idx_vuln_server_target_cve').on(
      table.serverId,
      table.targetId,
      table.cveId,
    ),
    index('idx_vuln_last_scan_id').on(table.lastScanId),
    index('idx_vuln_cve_id').on(table.cveId),
    index('idx_vuln_layer').on(table.layer),
  ],
);

export const vulnerabilityIgnores = sqliteTable(
  'vulnerability_ignores',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    cveId: text('cve_id').notNull(),
    pkgName: text('pkg_name'),
    serverId: integer('server_id').references(() => servers.id, {
      onDelete: 'cascade',
    }),
    targetId: integer('target_id').references(() => targets.id, {
      onDelete: 'cascade',
    }),
    status: text('status').notNull().default('ignored'),
    reason: text('reason').notNull(),
    createdBy: text('created_by').notNull(),
    createdAt: text('created_at').notNull(),
  },
  (table) => [
    index('idx_vuln_ignores_cve').on(table.cveId),
    index('idx_vuln_ignores_server').on(table.serverId),
  ],
);

export const scanSnapshots = sqliteTable(
  'scan_snapshots',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    scanId: integer('scan_id')
      .notNull()
      .references(() => scans.id, { onDelete: 'cascade' }),
    serverId: integer('server_id')
      .notNull()
      .references(() => servers.id, { onDelete: 'cascade' }),
    recordedAt: text('recorded_at').notNull(),
    criticalCount: integer('critical_count').notNull().default(0),
    highCount: integer('high_count').notNull().default(0),
    mediumCount: integer('medium_count').notNull().default(0),
    lowCount: integer('low_count').notNull().default(0),
    fixableCount: integer('fixable_count').notNull().default(0),
    totalOpen: integer('total_open').notNull().default(0),
  },
  (table) => [
    index('idx_snapshots_recorded_at').on(table.recordedAt),
    index('idx_snapshots_server_id').on(table.serverId),
  ],
);

export const notificationChannels = sqliteTable('notification_channels', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  name: text('name').notNull(),
  type: text('type').notNull(),
  encryptedConfig: text('encrypted_config').notNull(),
  enabled: integer('enabled', { mode: 'boolean' }).notNull().default(true),
  minSeverity: text('min_severity').notNull().default('HIGH'),
  fixableOnly: integer('fixable_only', { mode: 'boolean' })
    .notNull()
    .default(true),
  newOnly: integer('new_only', { mode: 'boolean' }).notNull().default(true),
  lastSentAt: text('last_sent_at'),
  lastError: text('last_error'),
  createdAt: text('created_at').notNull(),
  updatedAt: text('updated_at').notNull(),
});

export const appSettings = sqliteTable('app_settings', {
  key: text('key').primaryKey(),
  value: text('value').notNull(),
  updatedAt: text('updated_at').notNull(),
});

export const registryCredentials = sqliteTable(
  'registry_credentials',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    name: text('name').notNull(),
    registry: text('registry').notNull().unique(),
    username: text('username').notNull(),
    secretEncrypted: text('secret_encrypted').notNull(),
    createdAt: text('created_at').notNull(),
    updatedAt: text('updated_at').notNull(),
  },
  (table) => [
    uniqueIndex('idx_registry_credentials_registry').on(table.registry),
  ],
);
