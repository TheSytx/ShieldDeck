import * as React from 'react';
import { Link, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowLeft,
  ShieldAlert,
  StopCircle,
  TrendingDown,
  TrendingUp,
} from 'lucide-react';
import { ScanLogViewer } from '@/components/scan-log-viewer';
import { ScanStatusBadge } from '@/components/severity-badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Spinner } from '@/components/ui/spinner';
import { useToast } from '@/components/ui/toast';
import { api } from '@/lib/api';
import { subscribeScanLogs } from '@/lib/sse-client';
import { formatDateTime, formatDuration } from '@/lib/utils';

export function ScanDetailPage() {
  const { id } = useParams();
  const scanId = Number(id);
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [liveLines, setLiveLines] = React.useState<string[]>([]);

  const scanQuery = useQuery({
    queryKey: ['scan', scanId],
    queryFn: () => api.scans.get(scanId),
    enabled: Number.isFinite(scanId),
    refetchInterval: (query) => {
      const status = query.state.data?.scan.status;
      return status === 'running' || status === 'queued' ? 3000 : false;
    },
  });

  const scan = scanQuery.data?.scan;

  React.useEffect(() => {
    if (!scan) return;
    const initial = scan.logsText
      ? scan.logsText.split(/\r?\n/).filter((line) => line.length > 0)
      : [];
    setLiveLines(initial);
  }, [scan?.id, scan?.logsText]);

  React.useEffect(() => {
    if (!Number.isFinite(scanId)) return;
    return subscribeScanLogs((event) => {
      if (event.scanId !== scanId) return;
      setLiveLines((prev) =>
        prev[prev.length - 1] === event.line ? prev : [...prev, event.line],
      );
    });
  }, [scanId]);

  const cancelMutation = useMutation({
    mutationFn: () => api.scans.cancel(scanId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scan', scanId] });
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

  if (scanQuery.isLoading) {
    return (
      <div className="space-y-4">
        <div className="h-24 animate-pulse rounded-lg border border-[#222226] bg-[#111113]" />
        <div className="h-80 animate-pulse rounded-lg border border-[#222226] bg-[#111113]" />
      </div>
    );
  }

  if (!scan) {
    return (
      <Card>
        <CardContent className="p-6 text-center text-xs text-zinc-400">
          Scan #{id} not found.
        </CardContent>
      </Card>
    );
  }

  const isActive = scan.status === 'running' || scan.status === 'queued';

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <Button variant="outline" size="icon" asChild>
            <Link to="/scans" title="Back to Scans">
              <ArrowLeft className="h-4 w-4" />
            </Link>
          </Button>
          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="font-mono text-lg font-semibold text-zinc-100">
                Scan #{scan.id}
              </h1>
              <ScanStatusBadge status={scan.status} />
            </div>
            <p className="mt-0.5 text-xs text-zinc-400">
              {scan.serverName}
              {scan.targetName ? ` · ${scan.targetName}` : ''} · Triggered{' '}
              {formatDateTime(scan.createdAt)}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          {isActive ? (
            <Button
              variant="destructive"
              onClick={() => cancelMutation.mutate()}
              disabled={cancelMutation.isPending}
            >
              {cancelMutation.isPending ? (
                <Spinner className="h-3.5 w-3.5" />
              ) : (
                <StopCircle className="h-3.5 w-3.5" />
              )}
              {cancelMutation.isPending ? 'Cancelling...' : 'Cancel Scan'}
            </Button>
          ) : (
            <Button variant="secondary" asChild>
              <Link to={`/vulnerabilities?serverId=${scan.serverId}`}>
                <ShieldAlert className="h-3.5 w-3.5 text-[#05d7a0]" />
                View Server CVEs
              </Link>
            </Button>
          )}
        </div>
      </div>

      {/* Progress Bar */}
      <Card>
        <CardContent className="p-4 space-y-2.5">
          <div className="flex items-center justify-between text-xs">
            <span className="font-medium text-zinc-200">
              {scan.currentStep ?? scan.status}
            </span>
            <span className="font-mono text-zinc-400">
              {scan.targetsCompleted}/{scan.targetsTotal} targets · {scan.progress}% ·{' '}
              {formatDuration(scan.durationMs)}
            </span>
          </div>
          <div className="h-2 overflow-hidden rounded-full bg-[#222226]">
            <div
              className={`h-full transition-all duration-300 ${
                scan.status === 'failed'
                  ? 'bg-[#ef4444]'
                  : scan.status === 'completed_with_warnings'
                    ? 'bg-[#f59e0b]'
                    : 'bg-[#05d7a0]'
              }`}
              style={{ width: `${scan.progress}%` }}
            />
          </div>
          {scan.errorMessage && (
            <p className="text-xs text-amber-400">{scan.errorMessage}</p>
          )}
        </CardContent>
      </Card>

      {/* Metrics & Diff */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        <Card>
          <CardContent className="p-3.5">
            <span className="text-[10px] uppercase tracking-wider text-zinc-500">
              Critical
            </span>
            <p className="mt-1 font-mono text-xl font-bold text-[#ef4444]">
              {scan.criticalCount}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <span className="text-[10px] uppercase tracking-wider text-zinc-500">
              High
            </span>
            <p className="mt-1 font-mono text-xl font-bold text-[#f97316]">
              {scan.highCount}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <span className="text-[10px] uppercase tracking-wider text-zinc-500">
              Medium
            </span>
            <p className="mt-1 font-mono text-xl font-bold text-[#f59e0b]">
              {scan.mediumCount}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <span className="text-[10px] uppercase tracking-wider text-zinc-500">
              Low
            </span>
            <p className="mt-1 font-mono text-xl font-bold text-zinc-400">
              {scan.lowCount}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <span className="flex items-center gap-1 text-[10px] uppercase tracking-wider text-zinc-500">
              <TrendingUp className="h-3 w-3 text-red-400" />
              New CVEs
            </span>
            <p className="mt-1 font-mono text-xl font-bold text-red-400">
              +{scan.newCount}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <span className="flex items-center gap-1 text-[10px] uppercase tracking-wider text-zinc-500">
              <TrendingDown className="h-3 w-3 text-[#05d7a0]" />
              Fixed CVEs
            </span>
            <p className="mt-1 font-mono text-xl font-bold text-[#05d7a0]">
              -{scan.fixedCount}
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Live SSE Log Console */}
      <ScanLogViewer lines={liveLines} isLive={isActive} />
    </div>
  );
}
