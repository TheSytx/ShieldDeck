import crypto from 'node:crypto';
import type { Response } from 'express';
import type { SseEventType } from '@shielddeck/shared';

interface SseClient {
  id: string;
  res: Response;
}

class SseHub {
  private clients = new Map<string, SseClient>();
  private heartbeatTimer: NodeJS.Timeout | null = null;

  constructor() {
    this.heartbeatTimer = setInterval(() => {
      for (const [id, client] of this.clients.entries()) {
        try {
          client.res.write(': heartbeat\n\n');
        } catch {
          this.clients.delete(id);
        }
      }
    }, 25000);
    this.heartbeatTimer.unref();
  }

  addClient(res: Response): string {
    const id = crypto.randomUUID();
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders();

    this.clients.set(id, { id, res });
    this.sendToClient(res, 'connected', { clientId: id, connectedAt: new Date().toISOString() });

    res.on('close', () => {
      this.clients.delete(id);
    });

    return id;
  }

  broadcast(event: SseEventType, payload: unknown): void {
    const serialized = `event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const [id, client] of this.clients.entries()) {
      try {
        client.res.write(serialized);
      } catch {
        this.clients.delete(id);
      }
    }
  }

  private sendToClient(res: Response, event: SseEventType, payload: unknown): void {
    try {
      res.write(`event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`);
    } catch {
      // Ignore write failures on disconnected clients
    }
  }
}

export const sseHub = new SseHub();
