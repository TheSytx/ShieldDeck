import { useEffect, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import type {
  QueueStatusDto,
  SseScanLogEvent,
  SseScanUpdateEvent,
} from '@shielddeck/shared';

type LogListener = (event: SseScanLogEvent) => void;

const logListeners = new Set<LogListener>();

export function subscribeScanLogs(listener: LogListener): () => void {
  logListeners.add(listener);
  return () => {
    logListeners.delete(listener);
  };
}

export function useLiveEvents(enabled: boolean): boolean {
  const queryClient = useQueryClient();
  const [connected, setConnected] = useState(false);

  useEffect(() => {
    if (!enabled) {
      setConnected(false);
      return;
    }

    const source = new EventSource('/api/events', { withCredentials: true });

    const onConnected = () => {
      setConnected(true);
    };

    source.onopen = () => {
      setConnected(true);
    };

    source.onerror = () => {
      setConnected(false);
    };

    const onQueueUpdated = (ev: MessageEvent<string>) => {
      try {
        const data = JSON.parse(ev.data) as QueueStatusDto;
        queryClient.setQueryData(['queue-status'], data);
      } catch {
        // ignore parse errors
      }
    };

    const onScanUpdated = (ev: MessageEvent<string>) => {
      try {
        const { scan } = JSON.parse(ev.data) as SseScanUpdateEvent;
        queryClient.invalidateQueries({ queryKey: ['scans'] });
        queryClient.invalidateQueries({ queryKey: ['scan', scan.id] });
        queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      } catch {
        // ignore parse errors
      }
    };

    const onScanCompleted = (ev: MessageEvent<string>) => {
      try {
        const { scan } = JSON.parse(ev.data) as SseScanUpdateEvent;
        queryClient.invalidateQueries({ queryKey: ['scans'] });
        queryClient.invalidateQueries({ queryKey: ['scan', scan.id] });
        queryClient.invalidateQueries({ queryKey: ['dashboard'] });
        queryClient.invalidateQueries({ queryKey: ['servers'] });
        queryClient.invalidateQueries({ queryKey: ['targets'] });
        queryClient.invalidateQueries({ queryKey: ['vulnerabilities'] });
        queryClient.invalidateQueries({ queryKey: ['analytics'] });
      } catch {
        // ignore parse errors
      }
    };

    const onScanLog = (ev: MessageEvent<string>) => {
      try {
        const data = JSON.parse(ev.data) as SseScanLogEvent;
        for (const listener of logListeners) {
          listener(data);
        }
      } catch {
        // ignore parse errors
      }
    };

    source.addEventListener('connected', onConnected as EventListener);
    source.addEventListener('queue:updated', onQueueUpdated as EventListener);
    source.addEventListener('scan:updated', onScanUpdated as EventListener);
    source.addEventListener('scan:completed', onScanCompleted as EventListener);
    source.addEventListener('scan:log', onScanLog as EventListener);

    return () => {
      setConnected(false);
      source.close();
    };
  }, [enabled, queryClient]);

  return connected;
}
