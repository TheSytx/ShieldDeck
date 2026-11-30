import { Router } from 'express';
import { getVersionInfo } from '../services/version.js';

export const systemRouter = Router();

systemRouter.get('/version', async (req, res, next) => {
  try {
    const force = req.query.refresh === 'true';
    const info = await getVersionInfo(force);
    res.json(info);
  } catch (err) {
    next(err);
  }
});
