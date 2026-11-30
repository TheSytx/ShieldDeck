import { LRUCache } from 'lru-cache';

export const versionCache = new LRUCache<string, Record<string, unknown>>({
  max: 16,
  ttl: 6 * 60 * 60 * 1000, // 6 hours
});

export const runtimeCache = new LRUCache<string, string>({
  max: 64,
  ttl: 10 * 60 * 1000,
});
