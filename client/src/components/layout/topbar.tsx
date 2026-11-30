import { Link, useLocation } from 'react-router-dom';
import { ChevronRight, Loader2, Plus, Radar } from 'lucide-react';
import type { QueueStatusDto } from '@shielddeck/shared';
import { Button } from '@/components/ui/button';

interface TopbarProps {
  queue?: QueueStatusDto;
  serversCount: number;
  onScanAll: () => void;
  scanningAll: boolean;
  onAddServer: () => void;
}

const ROUTE_TITLES: Record<string, string> = {
  '/': 'Dashboard',
  '/servers': 'Servers',
  '/targets': 'Targets',
  '/vulnerabilities': 'Vulnerabilities',
  '/scans': 'Scans',
  '/analytics': 'Analytics',
  '/notifications': 'Notifications',
  '/settings': 'Settings',
};

export function Topbar({
  queue,
  serversCount,
  onScanAll,
  scanningAll,
  onAddServer,
}: TopbarProps) {
  const location = useLocation();
  const isScanDetail = location.pathname.startsWith('/scans/');
  const currentTitle = isScanDetail
    ? `Scan #${location.pathname.split('/')[2] ?? ''}`
    : (ROUTE_TITLES[location.pathname] ?? 'Overview');

  const isDashboard = location.pathname === '/';
  const isServersPage = location.pathname === '/servers';
  const hasServers = serversCount > 0;
  const queueBusy = Boolean(
    queue?.activeScanId || (queue?.queuedCount ?? 0) > 0,
  );

  return (
    <header className="sticky top-0 z-30 flex h-14 shrink-0 items-center justify-between border-b border-[#222226] bg-[#09090b] px-6">
      {/* Breadcrumb */}
      <div className="flex items-center gap-2 text-xs">
        <Link
          to="/"
          className="font-medium text-zinc-500 transition-colors hover:text-zinc-200"
        >
          Workspace
        </Link>
        {isScanDetail && (
          <>
            <ChevronRight className="h-3.5 w-3.5 text-zinc-600" />
            <Link
              to="/scans"
              className="font-medium text-zinc-500 transition-colors hover:text-zinc-200"
            >
              Scans
            </Link>
          </>
        )}
        <ChevronRight className="h-3.5 w-3.5 text-zinc-600" />
        <span className="font-semibold text-zinc-100">{currentTitle}</span>
      </div>

      {/* Right contextual actions */}
      <div className="flex items-center gap-2.5">
        {queueBusy && queue?.activeScanId && (
          <Link
            to={`/scans/${queue.activeScanId}`}
            className="flex h-9 items-center gap-2 rounded-md border border-[#10b981]/30 bg-[#10b981]/10 px-3 text-xs font-medium text-[#05d7a0] transition-colors hover:bg-[#10b981]/15"
          >
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
            <span>
              Scanning {queue.activeServerName ?? `#${queue.activeScanId}`}
              {queue.queuedCount > 0 ? ` (+${queue.queuedCount} queued)` : ''}
            </span>
          </Link>
        )}

        {isServersPage ? (
          <Button onClick={onAddServer} className="h-9">
            <Plus className="h-4 w-4" />
            Add Server
          </Button>
        ) : !hasServers ? (
          <>
            <Button
              variant="secondary"
              disabled
              title="Add a server first to enable scanning"
              className="h-9 bg-[#18181b] text-[#71717a] border-[#222226]"
            >
              <Radar className="h-3.5 w-3.5" />
              Scan All
            </Button>
            {!isDashboard && (
              <Button onClick={onAddServer} className="h-9">
                <Plus className="h-4 w-4" />
                Add Server
              </Button>
            )}
          </>
        ) : (
          <>
            <Button variant="secondary" onClick={onAddServer} className="h-9">
              <Plus className="h-3.5 w-3.5" />
              Add Server
            </Button>
            <Button
              onClick={onScanAll}
              disabled={scanningAll}
              className="h-9"
            >
              {scanningAll ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Radar className="h-3.5 w-3.5" />
              )}
              Scan All
            </Button>
          </>
        )}
      </div>
    </header>
  );
}
