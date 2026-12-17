import { Router } from 'express';
import { sqlite } from '../db/index.js';
import { env } from '../config/env.js';

export const healthRouter = Router();

healthRouter.get('/', (_req, res) => {
  sqlite.prepare('SELECT 1').get();
  res.json({
    status: 'ok',
    service: 'shielddeck',
    version: env.appVersion,
    demoMode: env.demoMode,
    timestamp: new Date().toISOString(),
  });
});
