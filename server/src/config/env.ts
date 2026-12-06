import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';

dotenv.config();

const defaultDataDir = path.resolve(process.cwd(), 'data');
const dataDir = process.env.DATA_DIR
  ? path.resolve(process.env.DATA_DIR)
  : defaultDataDir;

fs.mkdirSync(dataDir, { recursive: true });

const trivyCacheDir = process.env.TRIVY_CACHE_DIR
  ? path.resolve(process.env.TRIVY_CACHE_DIR)
  : path.join(dataDir, 'trivy-cache');

fs.mkdirSync(trivyCacheDir, { recursive: true });

export const env = {
  port: Number(process.env.PORT ?? '3000'),
  nodeEnv: process.env.NODE_ENV ?? 'development',
  dataDir,
  dbPath: path.join(dataDir, 'shielddeck.db'),
  secretPath: path.join(dataDir, '.secret'),
  trivyCacheDir,
  trivyBin: process.env.TRIVY_BIN ?? 'trivy',
  appSecret: process.env.APP_SECRET?.trim() || null,
  cookieSecure: process.env.COOKIE_SECURE === 'true',
  disableUpdateCheck: process.env.DISABLE_UPDATE_CHECK === 'true',
  githubRepo: process.env.GITHUB_REPO?.trim() || 'TheSytx/ShieldDeck',
  appVersion: process.env.APP_VERSION?.trim() || '1.0.1',
  scanTempBase: process.env.SCAN_TEMP_DIR || '/tmp',
};
