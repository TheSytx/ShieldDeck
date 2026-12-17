import * as React from 'react';
import { useNavigate } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowUp,
  ArrowUpDown,
  ChevronDown,
  Clock,
  Compass,
  Fingerprint,
  Pencil,
  PlugZap,
  Plus,
  Radar,
  Search,
  Server,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import type { ServerDto } from '@shielddeck/shared';
import {
  ConnectionStatusBadge,
  HostKeyMismatchBadge,
  KevBadge,
  NotScannedBadge,
  RebootRequiredBadge,
  SeverityBadge,
} from '@/components/severity-badge';
import { ServerModal } from '@/components/server-modal';
import { UnusedKernelBanner } from '@/components/unused-kernel-banner';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { LoadingSpinner } from '@/components/ui/loading-spinner';
import { Spinner } from '@/components/ui/spinner';
import { InfoTooltip } from '@/components/ui/tooltip';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Input } from '@/components/ui/input';
import { useToast } from '@/components/ui/toast';
import { api } from '@/lib/api';
import { formatRelativeTime } from '@/lib/utils';

type SortOption = 'name' | 'risk' | 'lastScanned';

const SORT_LABELS: Record<SortOption, string> = {
  name: 'Name (A-Z)',
  risk: 'Highest Risk',
  lastScanned: 'Last Scanned',
};

export function ServersPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [search, setSearch] = React.useState('');
  const [sortBy, setSortBy] = React.useState<SortOption>('risk');
  const [modalOpen, setModalOpen] = React.useState(false);
  const [editingServer, setEditingServer] = React.useState<ServerDto | null>(
    null,
  );
  const [serverToDelete, setServerToDelete] = React.useState<ServerDto | null>(
    null,
  );
  const [serverToTrustKey, setServerToTrustKey] =
    React.useState<ServerDto | null>(null);
  const [busyMap, setBusyMap] = React.useState<Record<string, boolean>>({});

  const serversQuery = useQuery({
    queryKey: ['servers'],
    queryFn: api.servers.list,
  });

  const setBusy = (key: string, value: boolean) => {
    setBusyMap((prev) => ({ ...prev, [key]: value }));
  };

  const handleTestConnection = async (server: ServerDto) => {
    const key = `test-${server.id}`;
    setBusy(key, true);
    try {
      const res = await api.servers.testSaved(server.id);
      queryClient.invalidateQueries({ queryKey: ['servers'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      toast({
        variant: res.ok ? 'success' : 'error',
        title: res.ok
          ? `${server.name}: Connected`
          : `${server.name}: Connection failed`,
        description: res.message,
      });
    } catch (err) {
      toast({
        variant: 'error',
        title: 'Connection test failed',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    } finally {
      setBusy(key, false);
    }
  };

  const handleDiscover = async (server: ServerDto) => {
    const key = `discover-${server.id}`;
    setBusy(key, true);
    try {
      const res = await api.servers.discover(server.id);
      queryClient.invalidateQueries({ queryKey: ['servers'] });
      queryClient.invalidateQueries({ queryKey: ['targets'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      toast({
        variant: 'success',
        title: `Discovered targets on ${server.name}`,
        description: `OS: ${res.osFound} · Docker: ${res.dockerFound} · Node.js: ${res.nodejsFound}${
          res.dockerWarning ? ` (${res.dockerWarning})` : ''
        }`,
      });
    } catch (err) {
      toast({
        variant: 'error',
        title: `Discovery failed on ${server.name}`,
        description: err instanceof Error ? err.message : 'SSH discovery error',
      });
    } finally {
      setBusy(key, false);
    }
  };

  const handleScanNow = async (server: ServerDto) => {
    const key = `scan-${server.id}`;
    setBusy(key, true);
    try {
      const res = await api.servers.scan(server.id);
      queryClient.invalidateQueries({ queryKey: ['scans'] });
      queryClient.invalidateQueries({ queryKey: ['queue-status'] });
      toast({
        variant: 'success',
        title: `Scan #${res.scan.id} queued`,
        description: `Scanning pinned targets on ${server.name}.`,
      });
      navigate(`/scans/${res.scan.id}`);
    } catch (err) {
      toast({
        variant: 'error',
        title: 'Could not start scan',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    } finally {
      setBusy(key, false);
    }
  };

  const deleteMutation = useMutation({
    mutationFn: (id: number) => api.servers.remove(id),
    onSuccess: () => {
      setServerToDelete(null);
      queryClient.invalidateQueries({ queryKey: ['servers'] });
      queryClient.invalidateQueries({ queryKey: ['targets'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      toast({
        variant: 'info',
        title: 'Server deleted',
        description: 'Associated targets and findings were removed.',
      });
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Failed to delete server',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const trustHostKeyMutation = useMutation({
    mutationFn: (server: ServerDto) =>
      api.servers.trustHostKey(server.id, {
        fingerprint: server.hostKeyMismatchFingerprint ?? undefined,
      }),
    onSuccess: (res) => {
      setServerToTrustKey(null);
      queryClient.invalidateQueries({ queryKey: ['servers'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      toast({
        variant: 'success',
        title: 'New SSH host key trusted',
        description: `${res.server.name} is now pinned to ${res.server.hostKeyFingerprint ?? 'the new fingerprint'}.`,
      });
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Failed to trust host key',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const filteredServers = React.useMemo(() => {
    const list = serversQuery.data?.servers ?? [];
    const q = search.trim().toLowerCase();
    const matched = q
      ? list.filter(
          (s) =>
            s.name.toLowerCase().includes(q) ||
            s.host.toLowerCase().includes(q) ||
            (s.osName ?? '').toLowerCase().includes(q),
        )
      : [...list];

    matched.sort((a, b) => {
      if (sortBy === 'name') return a.name.localeCompare(b.name);
      if (sortBy === 'lastScanned') {
        return (b.lastScannedAt ?? '').localeCompare(a.lastScannedAt ?? '');
      }
      const riskA =
        a.counts.critical * 10 + a.counts.high * 4 + a.counts.medium * 2 + a.counts.low;
      const riskB =
        b.counts.critical * 10 + b.counts.high * 4 + b.counts.medium * 2 + b.counts.low;
      return riskB - riskA || a.name.localeCompare(b.name);
    });
    return matched;
  }, [serversQuery.data, search, sortBy]);

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-zinc-100">
          VPS Servers
        </h1>
        <p className="mt-0.5 text-xs text-zinc-400">
          Manage agentless SSH hosts, discover OS/Docker/Node.js targets, and trigger on-demand or scheduled Trivy scans.
        </p>
      </div>

      {/* Standardized h-9 Fixed-Width Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-[240px] shrink-0">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-zinc-500" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search servers or IPs..."
              className="h-9 pl-9 text-xs"
            />
          </div>

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                variant="outline"
                className="group h-9 w-[166px] shrink-0 justify-between gap-1.5 px-2.5 text-xs font-normal"
              >
                <span className="flex min-w-0 items-center gap-1.5">
                  <ArrowUpDown className="h-3.5 w-3.5 shrink-0 text-zinc-400" />
                  <span className="truncate">Sort: {SORT_LABELS[sortBy]}</span>
                </span>
                <ChevronDown className="h-3.5 w-3.5 shrink-0 text-zinc-400 transition-transform duration-200 group-data-[state=open]:rotate-180 group-data-[state=open]:text-[#05d7a0]" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start">
              <DropdownMenuLabel>Sort Servers By</DropdownMenuLabel>
              <DropdownMenuRadioGroup
                value={sortBy}
                onValueChange={(v) => setSortBy(v as SortOption)}
              >
                <DropdownMenuRadioItem value="risk">
                  Highest Risk
                </DropdownMenuRadioItem>
                <DropdownMenuRadioItem value="name">
                  Name (A-Z)
                </DropdownMenuRadioItem>
                <DropdownMenuRadioItem value="lastScanned">
                  Last Scanned
                </DropdownMenuRadioItem>
              </DropdownMenuRadioGroup>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {/* Server Cards */}
      {serversQuery.isLoading || !serversQuery.data ? (
        <Card>
          <CardContent className="p-0">
            <LoadingSpinner label="Loading servers..." className="py-20" />
          </CardContent>
        </Card>
      ) : filteredServers.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center py-14 text-center">
            <Server className="h-9 w-9 text-zinc-600" />
            <p className="mt-3 text-sm font-medium text-zinc-200">
              No servers found
            </p>
            <p className="mt-1 text-xs text-zinc-500">
              Add your first Linux VPS over SSH to discover targets and track CVEs.
            </p>
            <Button
              variant="secondary"
              className="mt-4 h-9"
              onClick={() => {
                setEditingServer(null);
                setModalOpen(true);
              }}
            >
              <Plus className="h-4 w-4" />
              Add Server
            </Button>
          </CardContent>
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {filteredServers.map((server) => (
            <Card key={server.id} className="overflow-hidden">
              <CardContent className="p-4 space-y-4">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="max-w-full truncate text-sm font-semibold text-zinc-100">
                        {server.name}
                      </h2>
                      <ConnectionStatusBadge status={server.connectionStatus} />
                      {server.hostKeyMismatch && (
                        <HostKeyMismatchBadge
                          expected={server.hostKeyFingerprint}
                          received={server.hostKeyMismatchFingerprint}
                        />
                      )}
                      {server.rebootRequired && (
                        <RebootRequiredBadge pkgs={server.rebootRequiredPkgs} />
                      )}
                      {!server.hostKeyMismatch && server.hostKeyFingerprint && (
                        <InfoTooltip
                          content={
                            <div className="space-y-1">
                              <p className="font-semibold text-zinc-100">
                                Pinned SSH Host Key
                                {server.hostKeyAlgorithm
                                  ? ` (${server.hostKeyAlgorithm})`
                                  : ''}
                              </p>
                              <p className="break-all font-mono text-[10.5px] text-[#05d7a0]">
                                {server.hostKeyFingerprint}
                              </p>
                            </div>
                          }
                        >
                          <span className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-[#222226] bg-[#09090b] text-zinc-400 hover:border-emerald-500/30 hover:text-[#05d7a0]">
                            <Fingerprint className="h-3 w-3 shrink-0" />
                          </span>
                        </InfoTooltip>
                      )}
                      {server.scheduleEnabled && server.scheduleCron && (
                        <span className="inline-flex shrink-0 items-center gap-1 rounded border border-[#222226] bg-[#09090b] px-1.5 py-0.5 font-mono text-[10px] text-zinc-400">
                          <Clock className="h-3 w-3 shrink-0 text-[#05d7a0]" />
                          {server.scheduleCron}
                        </span>
                      )}
                    </div>
                    <p className="truncate font-mono text-xs text-zinc-400">
                      {server.username}@{server.host}:{server.port}
                      {server.osName ? ` · ${server.osName}` : ''}
                      {server.activeKernel ? ` · ${server.activeKernel}` : ''}
                    </p>
                  </div>

                  <div className="flex shrink-0 items-center gap-1">
                    <InfoTooltip content="Edit server">
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        aria-label="Edit server"
                        onClick={() => {
                          setEditingServer(server);
                          setModalOpen(true);
                        }}
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </Button>
                    </InfoTooltip>
                    <InfoTooltip content="Delete server">
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        aria-label="Delete server"
                        className="border border-transparent text-zinc-400 hover:border-red-500/30 hover:bg-red-500/10 hover:text-red-400"
                        onClick={() => setServerToDelete(server)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </InfoTooltip>
                  </div>
                </div>

                {/* Stats Row */}
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[#222226] bg-[#09090b] px-3 py-2 text-xs">
                  <div className="flex flex-wrap items-center gap-1.5">
                    {!server.lastScannedAt ? (
                      <NotScannedBadge />
                    ) : server.counts.total === 0 ? (
                      <SeverityBadge severity="CLEAN" />
                    ) : (
                      <>
                        {server.counts.kev > 0 && (
                          <KevBadge count={server.counts.kev} />
                        )}
                        {server.counts.critical > 0 && (
                          <SeverityBadge
                            severity="CRITICAL"
                            count={server.counts.critical}
                          />
                        )}
                        {server.counts.high > 0 && (
                          <SeverityBadge
                            severity="HIGH"
                            count={server.counts.high}
                          />
                        )}
                        {server.counts.medium > 0 && (
                          <SeverityBadge
                            severity="MEDIUM"
                            count={server.counts.medium}
                          />
                        )}
                        {server.counts.low > 0 && (
                          <SeverityBadge
                            severity="LOW"
                            count={server.counts.low}
                          />
                        )}
                      </>
                    )}
                  </div>
                  <div className="flex items-center gap-3 text-[11px] text-zinc-400">
                    {server.updatesAvailableCount > 0 && (
                      <InfoTooltip content="Docker image updates available on this host">
                        <button
                          type="button"
                          onClick={() => navigate(`/targets?serverId=${server.id}`)}
                          className="inline-flex cursor-pointer items-center gap-1 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-[10.5px] font-medium text-[#05d7a0] transition-colors hover:border-emerald-400/60 hover:bg-emerald-500/20"
                        >
                          <ArrowUp className="h-3 w-3 shrink-0" />
                          {server.updatesAvailableCount}{' '}
                          {server.updatesAvailableCount === 1 ? 'update' : 'updates'}
                        </button>
                      </InfoTooltip>
                    )}
                    <button
                      type="button"
                      onClick={() => navigate(`/targets?serverId=${server.id}`)}
                      className="cursor-pointer hover:text-[#05d7a0] hover:underline"
                    >
                      {server.pinnedTargetCount}/{server.targetCount} targets pinned
                    </button>
                    <span>Scanned {formatRelativeTime(server.lastScannedAt)}</span>
                  </div>
                </div>

                {server.unusedKernels.length > 0 && (
                  <UnusedKernelBanner
                    kernels={server.unusedKernels}
                    dismissKey={`server-${server.id}`}
                  />
                )}

                {server.hostKeyMismatch && (
                  <div className="space-y-2.5 rounded-md border border-red-500/35 bg-red-500/10 p-3 text-xs">
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex min-w-0 items-start gap-2">
                        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
                        <div className="min-w-0 space-y-1">
                          <p className="font-semibold text-red-300">
                            SSH Host Key Mismatch Detected
                          </p>
                          <p className="text-[11px] leading-relaxed text-red-200/80">
                            Connections are blocked because this host presented a different SSH key than its pinned TOFU fingerprint.
                          </p>
                        </div>
                      </div>
                      <Button
                        size="sm"
                        variant="destructive"
                        className="h-7 shrink-0 px-2.5 text-[11px]"
                        onClick={() => setServerToTrustKey(server)}
                      >
                        Trust New Fingerprint
                      </Button>
                    </div>
                    <div className="space-y-1 rounded border border-red-500/25 bg-[#09090b] px-2.5 py-2 font-mono text-[10.5px]">
                      <div className="break-all text-zinc-400">
                        Expected:{' '}
                        <span className="text-zinc-200">
                          {server.hostKeyFingerprint ?? '—'}
                        </span>
                      </div>
                      <div className="break-all text-red-400">
                        Received:{' '}
                        <span className="text-red-300">
                          {server.hostKeyMismatchFingerprint ?? '—'}
                        </span>
                      </div>
                    </div>
                  </div>
                )}

                {server.lastError && !server.hostKeyMismatch && (
                  <div className="rounded border border-red-500/30 bg-red-500/10 px-3 py-1.5 text-[11px] text-red-300">
                    {server.lastError}
                  </div>
                )}

                {/* Action Bar */}
                <div className="flex flex-wrap items-center gap-2 pt-0.5">
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={Boolean(busyMap[`test-${server.id}`])}
                    onClick={() => handleTestConnection(server)}
                  >
                    {busyMap[`test-${server.id}`] ? (
                      <Spinner />
                    ) : (
                      <PlugZap className="h-3.5 w-3.5 shrink-0" />
                    )}
                    Test SSH
                  </Button>

                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={Boolean(busyMap[`discover-${server.id}`])}
                    onClick={() => handleDiscover(server)}
                  >
                    {busyMap[`discover-${server.id}`] ? (
                      <Spinner />
                    ) : (
                      <Compass className="h-3.5 w-3.5 shrink-0 text-[#05d7a0]" />
                    )}
                    Discover Targets
                  </Button>

                  <Button
                    size="sm"
                    disabled={Boolean(busyMap[`scan-${server.id}`])}
                    onClick={() => handleScanNow(server)}
                    className="ml-auto"
                  >
                    {busyMap[`scan-${server.id}`] ? (
                      <Spinner />
                    ) : (
                      <Radar className="h-3.5 w-3.5 shrink-0" />
                    )}
                    Scan Server
                  </Button>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      <ServerModal
        open={modalOpen}
        onOpenChange={setModalOpen}
        editingServer={editingServer}
      />

      <ConfirmDialog
        open={Boolean(serverToTrustKey)}
        onOpenChange={(open) => {
          if (!open) setServerToTrustKey(null);
        }}
        title="Trust New SSH Host Key Fingerprint?"
        description={
          serverToTrustKey
            ? `Only confirm this if you intentionally reinstalled or rotated SSH host keys on "${serverToTrustKey.name}" (${serverToTrustKey.host}).\n\nExpected: ${serverToTrustKey.hostKeyFingerprint ?? 'None'}\nReceived: ${serverToTrustKey.hostKeyMismatchFingerprint ?? 'Unknown'}`
            : ''
        }
        confirmLabel="Trust New Fingerprint"
        loading={trustHostKeyMutation.isPending}
        onConfirm={() => {
          if (serverToTrustKey) {
            trustHostKeyMutation.mutate(serverToTrustKey);
          }
        }}
      />

      <ConfirmDialog
        open={Boolean(serverToDelete)}
        onOpenChange={(open) => {
          if (!open) setServerToDelete(null);
        }}
        title="Delete Server"
        description={
          serverToDelete
            ? `Permanently delete "${serverToDelete.name}" (${serverToDelete.host})? All discovered targets, scan history, and vulnerability findings for this host will be removed.`
            : ''
        }
        confirmLabel="Delete Server"
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (serverToDelete) {
            deleteMutation.mutate(serverToDelete.id);
          }
        }}
      />
    </div>
  );
}
