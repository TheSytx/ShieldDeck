import { Router } from 'express';
import { sseHub } from '../lib/sse.js';
import { scanQueue } from '../services/scan-queue.js';

export const eventsRouter = Router();

eventsRouter.get('/', (_req, res) => {
  sseHub.addClient(res);
  // Immediately emit current queue state
  res.write(
    `event: queue:updated\ndata: ${JSON.stringify(scanQueue.getStatus())}\n\n`,
  );
});
