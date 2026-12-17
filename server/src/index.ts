import dns from 'node:dns';
dns.setDefaultResultOrder('ipv4first');

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import cookieParser from 'cookie-parser';
import express from 'express';
import { env } from './config/env.js';
import { bootstrapDatabase } from './db/bootstrap.js';
import { seedDemoDatabase } from './demo/seed-demo.js';
import { getCookieSecret } from './lib/crypto.js';
import { initSetupToken } from './lib/setup-token.js';
import { demoReadOnlyGuard, requireAuth } from './middleware/auth.js';
import { errorHandler } from './middleware/error-handler.js';
import { analyticsRouter } from './routes/analytics.js';
import { authRouter } from './routes/auth.js';
import { dashboardRouter } from './routes/dashboard.js';
import { eventsRouter } from './routes/events.js';
import { healthRouter } from './routes/health.js';
import { notificationsRouter } from './routes/notifications.js';
import { registriesRouter } from './routes/registries.js';
import { scansRouter } from './routes/scans.js';
import { serversRouter } from './routes/servers.js';
import { settingsRouter } from './routes/settings.js';
import { systemRouter } from './routes/system.js';
import { targetsRouter } from './routes/targets.js';
import { vulnerabilitiesRouter } from './routes/vulnerabilities.js';
import { cisaKevService } from './services/cisa-kev.js';
import { scheduleManager } from './services/scheduler.js';

bootstrapDatabase();
if (env.demoMode) {
  seedDemoDatabase();
  console.log(
    '[ShieldDeck] Running in READ-ONLY DEMO MODE with isolated temporary SQLite database.',
  );
} else {
  cisaKevService.init();
  scheduleManager.reload();
  initSetupToken();
}

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

app.use(express.json({ limit: '2mb' }));
app.use(cookieParser(getCookieSecret()));

// Global read-only guard for DEMO_MODE (blocks all POST/PUT/PATCH/DELETE API calls)
app.use('/api', demoReadOnlyGuard);

// Public routes
app.use('/api/health', healthRouter);
app.use('/api/auth', authRouter);

// Authenticated routes
app.use('/api/dashboard', requireAuth, dashboardRouter);
app.use('/api/servers', requireAuth, serversRouter);
app.use('/api/targets', requireAuth, targetsRouter);
app.use('/api/scans', requireAuth, scansRouter);
app.use('/api/vulnerabilities', requireAuth, vulnerabilitiesRouter);
app.use('/api/analytics', requireAuth, analyticsRouter);
app.use('/api/notifications', requireAuth, notificationsRouter);
app.use('/api/registries', requireAuth, registriesRouter);
app.use('/api/settings', requireAuth, settingsRouter);
app.use('/api/system', requireAuth, systemRouter);
app.use('/api/events', requireAuth, eventsRouter);

// 404 for unknown API paths
app.use('/api', (_req, res) => {
  res.status(404).json({ error: 'API endpoint not found' });
});

// Serve built React SPA in production
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const clientDistDir = path.resolve(__dirname, '../../client/dist');

if (fs.existsSync(clientDistDir)) {
  app.use(express.static(clientDistDir, { index: false }));
  app.get('*', (_req, res) => {
    res.sendFile(path.join(clientDistDir, 'index.html'));
  });
}

app.use(errorHandler);

app.listen(env.port, '0.0.0.0', () => {
  console.log(
    `[ShieldDeck] Listening on http://0.0.0.0:${env.port} (${env.nodeEnv})`,
  );
});
