import { Router } from 'express';
import { buildAnalyticsData } from '../services/analytics.js';

export const analyticsRouter = Router();

analyticsRouter.get('/', (req, res) => {
  const days = Number(req.query.days ?? 30);
  res.json(buildAnalyticsData(Number.isFinite(days) ? days : 30));
});
