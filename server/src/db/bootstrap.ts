import { sqlite } from './index.js';

export function bootstrapDatabase(): void {
  sqlite.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);

    CREATE TABLE IF NOT EXISTS servers (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL UNIQUE,
      host TEXT NOT NULL,
      port INTEGER NOT NULL DEFAULT 22,
      username TEXT NOT NULL,
      auth_type TEXT NOT NULL,
      encrypted_credential TEXT NOT NULL,
      encrypted_passphrase TEXT,
      scan_roots TEXT NOT NULL DEFAULT '/srv,/opt,/home,/root,/var/www',
      os_name TEXT,
      os_id TEXT,
      os_version TEXT,
      docker_available INTEGER NOT NULL DEFAULT 0,
      schedule_enabled INTEGER NOT NULL DEFAULT 0,
      schedule_cron TEXT,
      connection_status TEXT NOT NULL DEFAULT 'unknown',
      last_error TEXT,
      last_tested_at TEXT,
      last_discovered_at TEXT,
      last_scanned_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS targets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
      type TEXT NOT NULL,
      name TEXT NOT NULL,
      identifier TEXT NOT NULL,
      metadata_json TEXT NOT NULL DEFAULT '{}',
      pinned INTEGER NOT NULL DEFAULT 1,
      manual INTEGER NOT NULL DEFAULT 0,
      last_scan_status TEXT,
      last_scan_error TEXT,
      last_scanned_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE UNIQUE INDEX IF NOT EXISTS idx_targets_server_type_ident
      ON targets(server_id, type, identifier);
    CREATE INDEX IF NOT EXISTS idx_targets_server_id ON targets(server_id);
    CREATE INDEX IF NOT EXISTS idx_targets_pinned ON targets(pinned);

    CREATE TABLE IF NOT EXISTS scans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
      target_id INTEGER REFERENCES targets(id) ON DELETE SET NULL,
      batch_id TEXT,
      trigger TEXT NOT NULL DEFAULT 'manual',
      status TEXT NOT NULL DEFAULT 'queued',
      progress INTEGER NOT NULL DEFAULT 0,
      current_step TEXT,
      targets_total INTEGER NOT NULL DEFAULT 0,
      targets_completed INTEGER NOT NULL DEFAULT 0,
      critical_count INTEGER NOT NULL DEFAULT 0,
      high_count INTEGER NOT NULL DEFAULT 0,
      medium_count INTEGER NOT NULL DEFAULT 0,
      low_count INTEGER NOT NULL DEFAULT 0,
      fixable_count INTEGER NOT NULL DEFAULT 0,
      new_count INTEGER NOT NULL DEFAULT 0,
      fixed_count INTEGER NOT NULL DEFAULT 0,
      duration_ms INTEGER,
      error_message TEXT,
      logs_text TEXT NOT NULL DEFAULT '',
      started_at TEXT,
      finished_at TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_scans_server_id ON scans(server_id);
    CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);
    CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at);

    CREATE TABLE IF NOT EXISTS vulnerabilities (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      fingerprint TEXT NOT NULL UNIQUE,
      server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
      target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
      last_scan_id INTEGER REFERENCES scans(id) ON DELETE SET NULL,
      layer TEXT NOT NULL,
      cve_id TEXT NOT NULL,
      pkg_name TEXT NOT NULL,
      pkg_path TEXT,
      installed_version TEXT NOT NULL,
      fixed_version TEXT,
      is_fixable INTEGER NOT NULL DEFAULT 0,
      severity TEXT NOT NULL,
      cvss_score REAL,
      cvss_vector TEXT,
      title TEXT,
      description TEXT,
      primary_url TEXT,
      references_json TEXT NOT NULL DEFAULT '[]',
      published_date TEXT,
      status TEXT NOT NULL DEFAULT 'open',
      first_seen_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      fixed_at TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_vuln_server_status ON vulnerabilities(server_id, status);
    CREATE INDEX IF NOT EXISTS idx_vuln_target_status ON vulnerabilities(target_id, status);
    CREATE INDEX IF NOT EXISTS idx_vuln_severity_fixable ON vulnerabilities(severity, is_fixable);
    CREATE INDEX IF NOT EXISTS idx_vuln_cve_id ON vulnerabilities(cve_id);
    CREATE INDEX IF NOT EXISTS idx_vuln_layer ON vulnerabilities(layer);

    CREATE TABLE IF NOT EXISTS vulnerability_ignores (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      cve_id TEXT NOT NULL,
      pkg_name TEXT,
      server_id INTEGER REFERENCES servers(id) ON DELETE CASCADE,
      target_id INTEGER REFERENCES targets(id) ON DELETE CASCADE,
      status TEXT NOT NULL DEFAULT 'ignored',
      reason TEXT NOT NULL,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_vuln_ignores_cve ON vulnerability_ignores(cve_id);
    CREATE INDEX IF NOT EXISTS idx_vuln_ignores_server ON vulnerability_ignores(server_id);

    CREATE TABLE IF NOT EXISTS scan_snapshots (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
      server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
      recorded_at TEXT NOT NULL,
      critical_count INTEGER NOT NULL DEFAULT 0,
      high_count INTEGER NOT NULL DEFAULT 0,
      medium_count INTEGER NOT NULL DEFAULT 0,
      low_count INTEGER NOT NULL DEFAULT 0,
      fixable_count INTEGER NOT NULL DEFAULT 0,
      total_open INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_snapshots_recorded_at ON scan_snapshots(recorded_at);
    CREATE INDEX IF NOT EXISTS idx_snapshots_server_id ON scan_snapshots(server_id);

    CREATE TABLE IF NOT EXISTS notification_channels (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      type TEXT NOT NULL,
      encrypted_config TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      min_severity TEXT NOT NULL DEFAULT 'HIGH',
      fixable_only INTEGER NOT NULL DEFAULT 1,
      new_only INTEGER NOT NULL DEFAULT 1,
      last_sent_at TEXT,
      last_error TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS app_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
  `);

  // Recover any scans left in running/queued state after an unexpected restart
  sqlite.exec(`
    UPDATE scans
    SET status = 'failed',
        error_message = 'Interrupted by server restart',
        finished_at = COALESCE(finished_at, datetime('now'))
    WHERE status IN ('running', 'queued');
  `);
}
