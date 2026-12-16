import * as React from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  ExternalLink,
  StopCircle,
  Trash2,
} from 'lucide-react';
import type { ScanDto } from '@shielddeck/shared';
import { ScanStatusBadge } from '@/components/severity-badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { LoadingSpinner } from '@/components/ui/loading-spinner';
import { Spinner } from '@/components/ui/spinner';
import { InfoTooltip } from '@/components/ui/tooltip';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useToast } from '@/components/ui/toast';
import { api } from '@/lib/api';
import { formatDuration, formatRelativeTime } from '@/lib/utils';

export function ScansPage() {
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [serverFilter, setServerFilter] = React.useState('all');
  const [scanToDelete, setScanToDelete] = React.useState<ScanDto | null>(null);

  const serversQuery = useQuery({
    queryKey: ['servers'],
    queryFn: api.servers.list,
  });

  const scansQuery = useQuery({
    queryKey: ['scans', serverFilter],
    queryFn: () =>
      api.scans.list(
        60,
        serverFilter !== 'all' ? Number(serverFilter) : undefined,
      ),
    refetchInterval: 8000,
  });

  const cancelMutation = useMutation({
    mutationFn: (id: number) => api.scans.cancel(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scans'] });
      queryClient.invalidateQueries({ queryKey: ['queue-status'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      toast({ variant: 'info', title: 'Scan cancellation requested' });
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Failed to cancel scan',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const cancellingId = cancelMutation.isPending ? cancelMutation.variables : null;

  const deleteMutation = useMutation({
    mutationFn: (id: number) => api.scans.remove(id),
    onSuccess: () => {
      setScanToDelete(null);
      queryClient.invalidateQueries({ queryKey: ['scans'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      toast({ variant: 'info', title: 'Scan record deleted' });
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Failed to delete scan',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const scans = scansQuery.data?.scans ?? [];
  const queue = scansQuery.data?.queue;

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-zinc-100">
          Scan Queue & History
        </h1>
        <p className="mt-0.5 text-xs text-zinc-400">
          Central Trivy scans execute sequentially (FIFO, concurrency = 1) to guarantee predictable low RAM usage.
        </p>
      </div>

      {/* Queue Banner */}
      {queue && (queue.activeScanId || queue.queuedCount > 0) && (
        <Card className="border-[#10b981]/30">
          <CardContent className="flex flex-wrap items-center justify-between gap-3 p-3.5">
            <div className="flex items-center gap-2.5 text-xs">
              <Spinner className="text-[#05d7a0]" />
              <span className="font-medium text-zinc-100">
                Active Job: #{queue.activeScanId} ({queue.activeServerName})
              </span>
              {queue.queuedCount > 0 && (
                <span className="rounded border border-[#222226] bg-[#09090b] px-2 py-0.5 font-mono text-[11px] text-zinc-400">
                  {queue.queuedCount} queued behind
                </span>
              )}
            </div>
            {queue.activeScanId && (
              <Button size="sm" variant="secondary" asChild>
                <Link to={`/scans/${queue.activeScanId}`}>
                  Watch Live Console
                  <ExternalLink className="h-3 w-3" />
                </Link>
              </Button>
            )}
          </CardContent>
        </Card>
      )}

      {/* Standardized h-9 Fixed-Width Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="w-[180px] shrink-0">
          <Select value={serverFilter} onValueChange={setServerFilter}>
            <SelectTrigger>
              <SelectValue placeholder="All Servers" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All Servers</SelectItem>
              {(serversQuery.data?.servers ?? []).map((srv) => (
                <SelectItem key={srv.id} value={String(srv.id)}>
                  {srv.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>

      {/* Scans Table */}
      <Card>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#222226] text-[10px] uppercase tracking-wider text-zinc-500">
                <th className="px-4 py-2.5 font-medium">ID</th>
                <th className="px-4 py-2.5 font-medium">Server / Scope</th>
                <th className="px-4 py-2.5 font-medium">Status & Progress</th>
                <th className="px-4 py-2.5 font-medium">Open Findings</th>
                <th className="px-4 py-2.5 font-medium">Diff</th>
                <th className="px-4 py-2.5 font-medium">Trigger</th>
                <th className="px-4 py-2.5 font-medium">Duration</th>
                <th className="px-4 py-2.5 font-medium">Created</th>
                <th className="px-4 py-2.5 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#222226]">
              {scansQuery.isLoading || !scansQuery.data ? (
                <tr>
                  <td colSpan={9} className="px-4 py-6">
                    <LoadingSpinner label="Loading scan history..." />
                  </td>
                </tr>
              ) : scans.length === 0 ? (
                <tr>
                  <td colSpan={9} className="px-4 py-14 text-center">
                    <Activity className="mx-auto h-7 w-7 text-zinc-600" />
                    <p className="mt-2 font-medium text-zinc-300">
                      No scans recorded yet
                    </p>
                  </td>
                </tr>
              ) : (
                scans.map((scan) => {
                  const isActive =
                    scan.status === 'running' || scan.status === 'queued';
                  return (
                    <tr
                      key={scan.id}
                      className="transition-colors hover:bg-[#18181b]"
                    >
                      <td className="px-4 py-3 font-mono">
                        <Link
                          to={`/scans/${scan.id}`}
                          className="font-semibold text-[#05d7a0] hover:underline"
                        >
                          #{scan.id}
                        </Link>
                      </td>
                      <td className="px-4 py-3">
                        <p className="font-medium text-zinc-100">
                          {scan.serverName}
                        </p>
                        <p className="text-[11px] text-zinc-500">
                          {scan.targetName ?? `All pinned targets (${scan.targetsTotal})`}
                        </p>
                      </td>
                      <td className="px-4 py-3">
                        <div className="space-y-1.5">
                          <ScanStatusBadge status={scan.status} />
                          {scan.status === 'running' && (
                            <div className="w-36">
                              <div className="h-1.5 overflow-hidden rounded-full bg-[#222226]">
                                <div
                                  className="h-full bg-[#05d7a0] transition-all duration-300"
                                  style={{ width: `${scan.progress}%` }}
                                />
                              </div>
                              <p className="mt-0.5 truncate text-[10px] text-zinc-500">
                                {scan.currentStep}
                              </p>
                            </div>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px]">
                        <span className="text-red-400">
                          {scan.criticalCount}C
                        </span>{' '}
                        <span className="text-orange-400">
                          {scan.highCount}H
                        </span>{' '}
                        <span className="text-amber-400">
                          {scan.mediumCount}M
                        </span>{' '}
                        <span className="text-zinc-500">{scan.lowCount}L</span>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px]">
                        {scan.newCount > 0 && (
                          <span className="mr-2 text-red-400">
                            +{scan.newCount}
                          </span>
                        )}
                        {scan.fixedCount > 0 && (
                          <span className="text-[#05d7a0]">
                            -{scan.fixedCount}
                          </span>
                        )}
                        {scan.newCount === 0 && scan.fixedCount === 0 && (
                          <span className="text-zinc-600">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3 capitalize text-zinc-400">
                        {scan.trigger.replace('-', ' ')}
                      </td>
                      <td className="px-4 py-3 font-mono text-zinc-400">
                        {formatDuration(scan.durationMs)}
                      </td>
                      <td className="px-4 py-3 text-zinc-400">
                        {formatRelativeTime(scan.createdAt)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-1">
                          <Button
                            size="sm"
                            variant="secondary"
                            className="h-7 px-2 text-[11px]"
                            asChild
                          >
                            <Link to={`/scans/${scan.id}`}>Logs</Link>
                          </Button>
                          {isActive ? (
                            <InfoTooltip content="Cancel scan">
                              <Button
                                size="icon-sm"
                                variant="ghost"
                                className="h-7 w-7 border border-transparent text-red-400 hover:border-red-500/40 hover:bg-red-500/15 hover:text-red-300"
                                aria-label="Cancel scan"
                                disabled={cancellingId === scan.id}
                                onClick={() => cancelMutation.mutate(scan.id)}
                              >
                                {cancellingId === scan.id ? (
                                  <Spinner className="h-3.5 w-3.5 text-red-400" />
                                ) : (
                                  <StopCircle className="h-3.5 w-3.5" />
                                )}
                              </Button>
                            </InfoTooltip>
                          ) : (
                            <InfoTooltip content="Delete scan">
                              <Button
                                size="icon-sm"
                                variant="ghost"
                                className="h-7 w-7 border border-transparent text-zinc-500 hover:border-red-500/30 hover:bg-red-500/10 hover:text-red-400"
                                aria-label="Delete scan"
                                onClick={() => setScanToDelete(scan)}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </Button>
                            </InfoTooltip>
                          )}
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

      <ConfirmDialog
        open={Boolean(scanToDelete)}
        onOpenChange={(open) => {
          if (!open) setScanToDelete(null);
        }}
        title="Delete Scan Record"
        description={
          scanToDelete
            ? `Permanently delete Scan #${scanToDelete.id} for "${scanToDelete.serverName}"? The stored console log and scan summary will be removed.`
            : ''
        }
        confirmLabel="Delete Scan"
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (scanToDelete) {
            deleteMutation.mutate(scanToDelete.id);
          }
        }}
      />
    </div>
  );
}
