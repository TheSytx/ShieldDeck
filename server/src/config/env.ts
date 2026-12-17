import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import dotenv from 'dotenv';

dotenv.config();

const demoMode = process.env.DEMO_MODE === 'true';

const defaultDataDir = path.resolve(process.cwd(), 'data');
const dataDir = process.env.DATA_DIR
  ? path.resolve(process.env.DATA_DIR)
  : defaultDataDir;

if (!demoMode) {
  fs.mkdirSync(dataDir, { recursive: true });
}

const trivyCacheDir = process.env.TRIVY_CACHE_DIR
  ? path.resolve(process.env.TRIVY_CACHE_DIR)
  : path.join(dataDir, 'trivy-cache');

if (!demoMode) {
  fs.mkdirSync(trivyCacheDir, { recursive: true });
}

// In DEMO_MODE, always use a fresh isolated temporary SQLite file and never touch production DATA_DIR
let resolvedDbPath = path.join(dataDir, 'shielddeck.db');
if (demoMode) {
  resolvedDbPath = path.join(os.tmpdir(), `shielddeck-demo-${process.pid}.db`);
  for (const suffix of ['', '-wal', '-shm']) {
    try {
      fs.rmSync(`${resolvedDbPath}${suffix}`, { force: true });
    } catch {
      // Ignore cleanup errors
    }
  }
}

export const env = {
  port: Number(process.env.PORT ?? '3000'),
  nodeEnv: process.env.NODE_ENV ?? 'development',
  demoMode,
  setupToken: process.env.SETUP_TOKEN?.trim() || null,
  dataDir,
  dbPath: resolvedDbPath,
  secretPath: path.join(dataDir, '.secret'),
  trivyCacheDir,
  trivyBin: process.env.TRIVY_BIN ?? 'trivy',
  appSecret: process.env.APP_SECRET?.trim() || null,
  cookieSecure: process.env.COOKIE_SECURE === 'true',
  disableUpdateCheck: process.env.DISABLE_UPDATE_CHECK === 'true',
  githubRepo: process.env.GITHUB_REPO?.trim() || 'TheSytx/ShieldDeck',
  appVersion: process.env.APP_VERSION?.trim() || '1.2.0',
  scanTempBase: process.env.SCAN_TEMP_DIR || '/tmp',
};
