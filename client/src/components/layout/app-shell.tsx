import * as React from 'react';
import { Outlet, useNavigate } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CommandPalette } from '@/components/layout/command-palette';
import { Sidebar } from '@/components/layout/sidebar';
import { Topbar } from '@/components/layout/topbar';
import { ServerModal } from '@/components/server-modal';
import { useToast } from '@/components/ui/toast';
import { api } from '@/lib/api';

interface AppShellProps {
  username: string;
  demoMode?: boolean;
  sseConnected: boolean;
  onLogout: () => void;
}

export function AppShell({
  username,
  demoMode = false,
  sseConnected,
  onLogout,
}: AppShellProps) {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [collapsed, setCollapsed] = React.useState(false);
  const [paletteOpen, setPaletteOpen] = React.useState(false);
  const [addServerOpen, setAddServerOpen] = React.useState(false);

  const serversQuery = useQuery({
    queryKey: ['servers'],
    queryFn: api.servers.list,
  });

  const queueQuery = useQuery({
    queryKey: ['queue-status'],
    queryFn: api.scans.queueStatus,
    refetchInterval: demoMode ? false : 15000,
  });

  const versionQuery = useQuery({
    queryKey: ['system-version'],
    queryFn: () => api.system.version(false),
    staleTime: 30 * 60 * 1000,
  });

  const scanAllMutation = useMutation({
    mutationFn: api.scans.scanAll,
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['scans'] });
      queryClient.invalidateQueries({ queryKey: ['queue-status'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      if (res.queuedCount === 0) {
        toast({
          variant: 'info',
          title: 'No servers configured',
          description: 'Add a VPS server first to start scanning.',
        });
        return;
      }
      toast({
        variant: 'success',
        title: `Queued ${res.queuedCount} server scan(s)`,
        description: 'Running sequentially with concurrency = 1 to protect RAM.',
      });
      if (res.scans[0]) {
        navigate(`/scans/${res.scans[0].id}`);
      }
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Failed to enqueue scans',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const activeScanCount =
    (queueQuery.data?.activeScanId ? 1 : 0) +
    (queueQuery.data?.queuedCount ?? 0);
  const serversCount = serversQuery.data?.servers.length ?? 0;

  return (
    <div className="flex h-screen overflow-hidden bg-[#09090b] text-zinc-100">
      <Sidebar
        collapsed={collapsed}
        onToggleCollapse={() => setCollapsed((prev) => !prev)}
        onOpenCommandPalette={() => setPaletteOpen(true)}
        username={username}
        demoMode={demoMode}
        sseConnected={sseConnected}
        onLogout={onLogout}
        versionInfo={versionQuery.data}
        activeScanCount={activeScanCount}
      />

      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <Topbar
          demoMode={demoMode}
          queue={queueQuery.data}
          serversCount={serversCount}
          onScanAll={() => scanAllMutation.mutate()}
          scanningAll={scanAllMutation.isPending}
          onAddServer={() => setAddServerOpen(true)}
        />

        <main className="flex-1 overflow-y-auto px-6 py-5">
          <div className="mx-auto max-w-[1440px]">
            <Outlet context={{ openAddServer: () => setAddServerOpen(true) }} />
          </div>
        </main>
      </div>

      <CommandPalette
        open={paletteOpen}
        onOpenChange={setPaletteOpen}
        onAddServer={() => setAddServerOpen(true)}
        onScanAll={() => scanAllMutation.mutate()}
      />

      <ServerModal
        open={addServerOpen}
        onOpenChange={setAddServerOpen}
        editingServer={null}
      />
    </div>
  );
}
