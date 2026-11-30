import type { NextFunction, Request, Response } from 'express';
import { ZodError } from 'zod';

export class HttpError extends Error {
  readonly statusCode: number;

  constructor(statusCode: number, message: string) {
    super(message);
    this.statusCode = statusCode;
  }
}

export function errorHandler(
  err: unknown,
  _req: Request,
  res: Response,
  _next: NextFunction,
): void {
  if (err instanceof ZodError) {
    const firstIssue = err.issues[0];
    res.status(400).json({
      error: firstIssue
        ? `${firstIssue.path.join('.') || 'input'}: ${firstIssue.message}`
        : 'Validation failed',
      details: err.issues,
    });
    return;
  }

  if (err instanceof HttpError) {
    res.status(err.statusCode).json({ error: err.message });
    return;
  }

  if (err instanceof Error) {
    const message = err.message || 'Internal server error';
    if (message.includes('UNIQUE constraint failed')) {
      res.status(409).json({ error: 'A record with the same unique key already exists' });
      return;
    }
    console.error('[ShieldDeck] Unhandled error:', err);
    res.status(500).json({ error: message });
    return;
  }

  res.status(500).json({ error: 'Unexpected internal error' });
}
