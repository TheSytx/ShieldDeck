import { Router } from 'express';
import { buildDashboardData } from '../services/analytics.js';

export const dashboardRouter = Router();

dashboardRouter.get('/', (_req, res) => {
  res.json(buildDashboardData());
});
