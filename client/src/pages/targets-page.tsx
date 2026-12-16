import * as React from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowUp,
  ArrowUpDown,
  Ban,
  ChevronDown,
  Crosshair,
  Info,
  Plus,
  Radar,
  RefreshCw,
  Search,
  Trash2,
} from 'lucide-react';
import type { TargetDto, TargetLayer } from '@shielddeck/shared';
import { LayerBadge } from '@/components/layer-badge';
import {
  ExcludedTargetBadge,
  TargetStatusBadge,
} from '@/components/severity-badge';
import { TargetModal } from '@/components/target-modal';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { LoadingSpinner } from '@/components/ui/loading-spinner';
import { Spinner } from '@/components/ui/spinner';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { InfoTooltip } from '@/components/ui/tooltip';
import { useToast } from '@/components/ui/toast';
import { api } from '@/lib/api';
import { cn, formatRelativeTime } from '@/lib/utils';

type TargetSort = 'risk' | 'name' | 'layer';

const SORT_LABELS: Record<TargetSort, string> = {
  risk: 'Most Vulnerable',
  name: 'Name (A-Z)',
  layer: 'Layer',
};

export function TargetsPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const initialServer = searchParams.get('serverId') || 'all';
  const [serverFilter, setServerFilter] = React.useState(initialServer);
  const [layerFilter, setLayerFilter] = React.useState<'all' | TargetLayer>('all');
  const [updatesOnly, setUpdatesOnly] = React.useState(false);
  const [search, setSearch] = React.useState('');
  const [sortBy, setSortBy] = React.useState<TargetSort>('risk');
  const [modalOpen, setModalOpen] = React.useState(false);
  const [targetToDelete, setTargetToDelete] = React.useState<TargetDto | null>(
    null,
  );

  const serversQuery = useQuery({
    queryKey: ['servers'],
    queryFn: api.servers.list,
  });

  const targetsQuery = useQuery({
    queryKey: ['targets'],
    queryFn: () => api.targets.list(),
  });

  const togglePinMutation = useMutation({
    mutationFn: ({ id, pinned }: { id: number; pinned: boolean }) =>
      api.targets.togglePin(id, pinned),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['targets'] });
      queryClient.invalidateQueries({ queryKey: ['servers'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      toast({
        variant: 'info',
        title: res.target.pinned ? 'Target pinned' : 'Target unpinned',
        description: res.target.name,
      });
    },
  });

  const scanTargetMutation = useMutation({
    mutationFn: (target: TargetDto) => api.targets.scan(target.id),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['scans'] });
      toast({
        variant: 'success',
        title: `Scan #${res.scan.id} queued`,
        description: res.scan.targetName ?? res.scan.serverName,
      });
      navigate(`/scans/${res.scan.id}`);
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Scan failed to enqueue',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: number) => api.targets.remove(id),
    onSuccess: () => {
      setTargetToDelete(null);
      queryClient.invalidateQueries({ queryKey: ['targets'] });
      queryClient.invalidateQueries({ queryKey: ['servers'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      toast({ variant: 'info', title: 'Target removed' });
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Failed to remove target',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const checkUpdatesMutation = useMutation({
    mutationFn: () =>
      api.targets.checkUpdates(
        serverFilter !== 'all' ? Number(serverFilter) : undefined,
      ),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['targets'] });
      queryClient.invalidateQueries({ queryKey: ['servers'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      queryClient.invalidateQueries({ queryKey: ['vulnerabilities'] });
      const { summary } = res;
      toast({
        variant: summary.updatesAvailable > 0 ? 'info' : 'success',
        title:
          summary.updatesAvailable > 0
            ? `${summary.updatesAvailable} Docker image update(s) available`
            : 'Docker images are up to date',
        description: `Checked ${summary.checked} image(s) · ${summary.upToDate} up to date${
          summary.skippedLocal > 0
            ? ` · ${summary.skippedLocal} local build(s) skipped`
            : ''
        }`,
      });
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Update check failed',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const filteredTargets = React.useMemo(() => {
    const list = targetsQuery.data?.targets ?? [];
    const q = search.trim().toLowerCase();
    const out = list.filter((t) => {
      if (serverFilter !== 'all' && String(t.serverId) !== serverFilter) {
        return false;
      }
      if (layerFilter !== 'all' && t.type !== layerFilter) return false;
      if (updatesOnly && t.updateAvailable !== true) return false;
      if (q) {
        const hay = `${t.name} ${t.identifier} ${t.serverName} ${t.composeWorkDir ?? ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    out.sort((a, b) => {
      if (sortBy === 'name') return a.name.localeCompare(b.name);
      if (sortBy === 'layer') {
        return a.type.localeCompare(b.type) || a.name.localeCompare(b.name);
      }
      const rA = a.counts.critical * 10 + a.counts.high * 4 + a.counts.total;
      const rB = b.counts.critical * 10 + b.counts.high * 4 + b.counts.total;
      return rB - rA || a.name.localeCompare(b.name);
    });
    return out;
  }, [targetsQuery.data, serverFilter, layerFilter, updatesOnly, search, sortBy]);

  const totalUpdatesAvailable = React.useMemo(() => {
    const list = targetsQuery.data?.targets ?? [];
    return list.filter((t) => {
      if (serverFilter !== 'all' && String(t.serverId) !== serverFilter) {
        return false;
      }
      return t.type === 'docker' && t.updateAvailable === true;
    }).length;
  }, [targetsQuery.data, serverFilter]);

  const bulkExcludeMutation = useMutation({
    mutationFn: async (targetsToExclude: TargetDto[]) => {
      await Promise.all(
        targetsToExclude.map((t) => api.targets.togglePin(t.id, false)),
      );
      return targetsToExclude.length;
    },
    onSuccess: (count) => {
      queryClient.invalidateQueries({ queryKey: ['targets'] });
      queryClient.invalidateQueries({ queryKey: ['servers'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      toast({
        variant: 'info',
        title: `Excluded ${count} failing target(s)`,
        description: 'They will be skipped during future scans.',
      });
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Failed to exclude targets',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const isFailingActiveTarget = (t: TargetDto) =>
    t.pinned &&
    (t.lastScanStatus === 'warning' ||
      t.lastScanStatus === 'failed' ||
      Boolean(t.lastScanError));

  const failingPinnedTargets = React.useMemo(
    () => filteredTargets.filter(isFailingActiveTarget),
    [filteredTargets],
  );

  const servers = serversQuery.data?.servers ?? [];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">
            Scan Targets
          </h1>
          <p className="mt-0.5 text-xs text-zinc-400">
            Pin or unpin discovered OS packages, Docker images, and Node.js projects, or check upstream Docker image updates.
          </p>
        </div>

        {totalUpdatesAvailable > 0 && (
          <InfoTooltip content="Click to filter targets with available Docker image updates">
            <button
              type="button"
              onClick={() => setUpdatesOnly((prev) => !prev)}
              className={cn(
                'inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-full border px-3 text-xs font-medium transition-colors',
                updatesOnly
                  ? 'border-[#05d7a0] bg-emerald-500/20 text-[#05d7a0]'
                  : 'border-emerald-500/35 bg-emerald-500/10 text-[#05d7a0] hover:border-emerald-400/60 hover:bg-emerald-500/15',
              )}
            >
              <ArrowUp className="h-3.5 w-3.5 shrink-0" />
              <span>
                {totalUpdatesAvailable} image{' '}
                {totalUpdatesAvailable === 1 ? 'update' : 'updates'} available
              </span>
            </button>
          </InfoTooltip>
        )}
      </div>

      {/* Standardized h-9 Fixed-Width Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-[210px] shrink-0">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-zinc-500" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter targets or paths..."
              className="h-9 pl-9 text-xs"
            />
          </div>

          <div className="w-[156px] shrink-0">
            <Select
              value={serverFilter}
              onValueChange={(v) => {
                setServerFilter(v);
                if (v === 'all') searchParams.delete('serverId');
                else searchParams.set('serverId', v);
                setSearchParams(searchParams, { replace: true });
              }}
            >
              <SelectTrigger>
                <SelectValue placeholder="All Servers" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Servers</SelectItem>
                {servers.map((srv) => (
                  <SelectItem key={srv.id} value={String(srv.id)}>
                    {srv.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          {/* Segmented Layer Filter (h-9) */}
          <div className="inline-flex h-9 shrink-0 items-center whitespace-nowrap rounded-md border border-[#222226] bg-[#09090b] p-0.5">
            {(
              [
                { id: 'all', label: 'All' },
                { id: 'os', label: 'OS' },
                { id: 'docker', label: 'Docker' },
                { id: 'nodejs', label: 'Node.js' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setLayerFilter(opt.id)}
                className={cn(
                  'h-full cursor-pointer rounded px-2.5 text-xs font-medium transition-colors',
                  layerFilter === opt.id
                    ? 'bg-[#18181b] text-[#05d7a0]'
                    : 'text-zinc-400 hover:text-zinc-200',
                )}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                variant="outline"
                className="group h-9 w-[172px] shrink-0 justify-between gap-1.5 px-2.5 text-xs font-normal"
              >
                <span className="flex min-w-0 items-center gap-1.5">
                  <ArrowUpDown className="h-3.5 w-3.5 shrink-0 text-zinc-400" />
                  <span className="truncate">Sort: {SORT_LABELS[sortBy]}</span>
                </span>
                <ChevronDown className="h-3.5 w-3.5 shrink-0 text-zinc-400 transition-transform duration-200 group-data-[state=open]:rotate-180 group-data-[state=open]:text-[#05d7a0]" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start">
              <DropdownMenuLabel>Sort Targets By</DropdownMenuLabel>
              <DropdownMenuRadioGroup
                value={sortBy}
                onValueChange={(v) => setSortBy(v as TargetSort)}
              >
                <DropdownMenuRadioItem value="risk">
                  Most Vulnerable
                </DropdownMenuRadioItem>
                <DropdownMenuRadioItem value="name">
                  Name (A-Z)
                </DropdownMenuRadioItem>
                <DropdownMenuRadioItem value="layer">
                  Layer
                </DropdownMenuRadioItem>
              </DropdownMenuRadioGroup>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          <Button
            variant="secondary"
            className="h-9 shrink-0 whitespace-nowrap"
            disabled={servers.length === 0 || checkUpdatesMutation.isPending}
            onClick={() => checkUpdatesMutation.mutate()}
          >
            {checkUpdatesMutation.isPending ? (
              <Spinner className="h-3.5 w-3.5 text-[#05d7a0]" />
            ) : (
              <RefreshCw className="h-3.5 w-3.5 shrink-0 text-[#05d7a0]" />
            )}
            Check Updates
          </Button>
          {failingPinnedTargets.length > 1 && (
            <Button
              variant="outline"
              className="h-9 shrink-0 whitespace-nowrap border-amber-500/35 bg-amber-500/10 text-amber-300 hover:border-amber-400/60 hover:bg-amber-500/20 hover:text-amber-200"
              disabled={bulkExcludeMutation.isPending}
              onClick={() => bulkExcludeMutation.mutate(failingPinnedTargets)}
            >
              {bulkExcludeMutation.isPending ? (
                <Spinner className="h-3.5 w-3.5 text-amber-300" />
              ) : (
                <Ban className="h-3.5 w-3.5 shrink-0" />
              )}
              Exclude Failing ({failingPinnedTargets.length})
            </Button>
          )}
          <Button
            className="h-9 shrink-0 whitespace-nowrap"
            disabled={servers.length === 0}
            onClick={() => setModalOpen(true)}
          >
            <Plus className="h-4 w-4" />
            Add Custom Target
          </Button>
        </div>
      </div>

      {/* Targets Table */}
      <Card>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#222226] text-[10px] uppercase tracking-wider text-zinc-500">
                <th className="px-4 py-2.5 font-medium">Pinned</th>
                <th className="px-4 py-2.5 font-medium">Target</th>
                <th className="px-4 py-2.5 font-medium">Server</th>
                <th className="px-4 py-2.5 font-medium">Layer</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
                <th className="px-4 py-2.5 font-medium">Open CVEs</th>
                <th className="px-4 py-2.5 font-medium">Last Scan</th>
                <th className="px-4 py-2.5 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#222226]">
              {targetsQuery.isLoading || !targetsQuery.data ? (
                <tr>
                  <td colSpan={8} className="px-4 py-6">
                    <LoadingSpinner label="Loading targets..." />
                  </td>
                </tr>
              ) : filteredTargets.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-12 text-center">
                    <Crosshair className="mx-auto h-7 w-7 text-zinc-600" />
                    <p className="mt-2 font-medium text-zinc-300">
                      No targets discovered yet
                    </p>
                    <p className="mt-1 text-[11px] text-zinc-500">
                      Run "Discover Targets" on a server or add a custom target manually.
                    </p>
                  </td>
                </tr>
              ) : (
                filteredTargets.map((target) => {
                  const isFailingPinned = isFailingActiveTarget(target);
                  return (
                  <tr
                    key={target.id}
                    className={cn(
                      'transition-colors hover:bg-[#18181b]',
                      !target.pinned && 'opacity-70 hover:opacity-100',
                    )}
                  >
                    <td className="px-4 py-3">
                      <Switch
                        checked={target.pinned}
                        onCheckedChange={(checked) =>
                          togglePinMutation.mutate({
                            id: target.id,
                            pinned: checked,
                          })
                        }
                      />
                    </td>
                    <td className="px-4 py-3">
                      <div className="max-w-md space-y-0.5">
                        <div className="flex min-w-0 items-center gap-2">
                          <span className="truncate font-medium text-zinc-100">
                            {target.name}
                          </span>
                          {target.type === 'docker' &&
                            target.updateAvailable === true && (
                              <InfoTooltip
                                content={
                                  <div className="space-y-1">
                                    <p className="font-semibold text-[#05d7a0]">
                                      Newer digest on registry
                                    </p>
                                    <div className="space-y-0.5 font-mono text-[10.5px] text-zinc-300">
                                      <div>
                                        Local:{' '}
                                        <span className="text-zinc-400">
                                          {target.localDigest?.slice(0, 19) ?? 'unknown'}
                                        </span>
                                      </div>
                                      <div>
                                        Remote:{' '}
                                        <span className="text-[#05d7a0]">
                                          {target.remoteDigest?.slice(0, 19) ?? 'unknown'}
                                        </span>
                                      </div>
                                    </div>
                                    {target.updateCheckedAt && (
                                      <p className="text-[10.5px] text-zinc-500">
                                        Checked {formatRelativeTime(target.updateCheckedAt)}
                                      </p>
                                    )}
                                  </div>
                                }
                              >
                                <span className="inline-flex shrink-0 items-center gap-0.5 whitespace-nowrap rounded-full border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-medium leading-none text-[#05d7a0]">
                                  <ArrowUp className="h-2.5 w-2.5 shrink-0" />
                                  Update available
                                </span>
                              </InfoTooltip>
                            )}
                          {target.manual && (
                            <span className="shrink-0 rounded border border-[#222226] bg-[#09090b] px-1 py-0.5 text-[9px] uppercase text-zinc-400">
                              Manual
                            </span>
                          )}
                          {!target.pinned && target.lastScanError && (
                            <InfoTooltip
                              content={
                                <div className="space-y-1">
                                  <p className="font-semibold text-zinc-200">
                                    Previous scan note
                                  </p>
                                  <p className="text-[11px] text-zinc-400">
                                    {target.lastScanError}
                                  </p>
                                </div>
                              }
                            >
                              <span
                                aria-label="Previous scan note"
                                className="inline-flex shrink-0 cursor-help items-center text-zinc-500 transition-colors hover:text-zinc-300"
                              >
                                <Info className="h-3.5 w-3.5 shrink-0" />
                              </span>
                            </InfoTooltip>
                          )}
                        </div>
                        <p className="truncate font-mono text-[11px] text-zinc-500">
                          {target.identifier}
                          {target.metadata.lockfile
                            ? ` (${target.metadata.lockfile})`
                            : ''}
                          {target.composeWorkDir
                            ? ` · ${target.composeWorkDir}`
                            : ''}
                        </p>
                        {target.pinned && target.lastScanError && (
                          <div className="flex items-center gap-1.5 pt-0.5 text-[11px] text-amber-400">
                            <AlertTriangle className="h-3 w-3 shrink-0" />
                            <InfoTooltip content={target.lastScanError}>
                              <span className="min-w-0 flex-1 truncate cursor-help">
                                {target.lastScanError}
                              </span>
                            </InfoTooltip>
                            <button
                              type="button"
                              onClick={() =>
                                togglePinMutation.mutate({
                                  id: target.id,
                                  pinned: false,
                                })
                              }
                              className="shrink-0 cursor-pointer rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-medium text-amber-300 transition-colors hover:border-amber-400/60 hover:bg-amber-500/20 hover:text-amber-200"
                            >
                              Exclude
                            </button>
                          </div>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-zinc-300">
                      {target.serverName}
                    </td>
                    <td className="px-4 py-3">
                      <LayerBadge layer={target.type} />
                    </td>
                    <td className="px-4 py-3">
                      {!target.pinned ? (
                        <ExcludedTargetBadge />
                      ) : (
                        <TargetStatusBadge status={target.lastScanStatus} />
                      )}
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px]">
                      {target.counts.total === 0 ? (
                        <span className="text-zinc-500">0</span>
                      ) : (
                        <button
                          type="button"
                          onClick={() =>
                            navigate(`/vulnerabilities?targetId=${target.id}`)
                          }
                          className="inline-flex cursor-pointer items-center gap-1.5 hover:underline"
                        >
                          {target.counts.critical > 0 && (
                            <span className="text-red-400">
                              {target.counts.critical}C
                            </span>
                          )}
                          {target.counts.high > 0 && (
                            <span className="text-orange-400">
                              {target.counts.high}H
                            </span>
                          )}
                          {target.counts.medium > 0 && (
                            <span className="text-amber-400">
                              {target.counts.medium}M
                            </span>
                          )}
                          {target.counts.low > 0 && (
                            <span className="text-zinc-400">
                              {target.counts.low}L
                            </span>
                          )}
                        </button>
                      )}
                    </td>
                    <td className="px-4 py-3 text-zinc-400">
                      {formatRelativeTime(target.lastScannedAt)}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-1">
                        {isFailingPinned && (
                          <InfoTooltip content="Exclude target from future scans">
                            <Button
                              size="sm"
                              variant="outline"
                              className="h-7 border-amber-500/35 bg-amber-500/10 px-2 text-[11px] text-amber-300 hover:border-amber-400/60 hover:bg-amber-500/20 hover:text-amber-200"
                              onClick={() =>
                                togglePinMutation.mutate({
                                  id: target.id,
                                  pinned: false,
                                })
                              }
                            >
                              <Ban className="h-3 w-3" />
                              Exclude
                            </Button>
                          </InfoTooltip>
                        )}
                        <Button
                          size="sm"
                          variant="secondary"
                          className="h-7 px-2 text-[11px]"
                          onClick={() => scanTargetMutation.mutate(target)}
                        >
                          <Radar className="h-3 w-3 text-[#05d7a0]" />
                          Scan
                        </Button>
                        <InfoTooltip content="Delete target">
                          <Button
                            size="icon-sm"
                            variant="ghost"
                            className="h-7 w-7 border border-transparent text-zinc-500 hover:border-red-500/30 hover:bg-red-500/10 hover:text-red-400"
                            aria-label="Delete target"
                            onClick={() => setTargetToDelete(target)}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </InfoTooltip>
                      </div>
                    </td>
                  </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </Card>

      <TargetModal
        open={modalOpen}
        onOpenChange={setModalOpen}
        servers={servers}
        defaultServerId={
          serverFilter !== 'all' ? Number(serverFilter) : undefined
        }
      />

      <ConfirmDialog
        open={Boolean(targetToDelete)}
        onOpenChange={(open) => {
          if (!open) setTargetToDelete(null);
        }}
        title="Remove Target"
        description={
          targetToDelete
            ? `Remove "${targetToDelete.name}" from ${targetToDelete.serverName}? Associated vulnerability findings for this target will also be deleted.`
            : ''
        }
        confirmLabel="Remove Target"
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (targetToDelete) {
            deleteMutation.mutate(targetToDelete.id);
          }
        }}
      />
    </div>
  );
}
