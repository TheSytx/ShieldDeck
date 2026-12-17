import * as React from 'react';
import { Link, useOutletContext } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  ArrowRight,
  Crosshair,
  Plus,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import type { VulnerabilityDto } from '@shielddeck/shared';
import { LayerBadge } from '@/components/layer-badge';
import {
  ConnectionStatusBadge,
  HostKeyMismatchBadge,
  KevBadge,
  NotScannedBadge,
  RebootRequiredBadge,
  ScanStatusBadge,
  SeverityBadge,
} from '@/components/severity-badge';
import { UnusedKernelBanner } from '@/components/unused-kernel-banner';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { VulnerabilityDrawer } from '@/components/vulnerability-drawer';
import { api } from '@/lib/api';
import { formatDuration, formatRelativeTime } from '@/lib/utils';

interface OutletCtx {
  openAddServer: () => void;
}

export function DashboardPage() {
  const { openAddServer } = useOutletContext<OutletCtx>();
  const [selectedVuln, setSelectedVuln] = React.useState<VulnerabilityDto | null>(
    null,
  );

  const dashboardQuery = useQuery({
    queryKey: ['dashboard'],
    queryFn: api.dashboard.get,
    refetchInterval: 20000,
  });

  if (dashboardQuery.isLoading || (!dashboardQuery.data && dashboardQuery.isFetching)) {
    return (
      <div className="space-y-5">
        <div className="space-y-2">
          <div className="h-6 w-44 animate-pulse rounded bg-[#141417]" />
          <div className="h-3.5 w-80 animate-pulse rounded bg-[#111113]" />
        </div>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {[1, 2, 3, 4].map((n) => (
            <div
              key={n}
              className="h-24 animate-pulse rounded-lg border border-[#222226] bg-[#111113]"
            />
          ))}
        </div>
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
          <div className="h-80 animate-pulse rounded-lg border border-[#222226] bg-[#111113] lg:col-span-2" />
          <div className="h-80 animate-pulse rounded-lg border border-[#222226] bg-[#111113]" />
        </div>
        <div className="h-52 animate-pulse rounded-lg border border-[#222226] bg-[#111113]" />
      </div>
    );
  }

  const data = dashboardQuery.data;
  if (!data) {
    return (
      <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-xs text-red-300">
        Failed to load dashboard overview.
      </div>
    );
  }

  const { summary } = data;
  const counts = summary.counts;
  const serversWithUnusedKernels = data.serverHealth.filter(
    (s) => s.unusedKernels.length > 0,
  );
  const allUnusedKernels = Array.from(
    new Set(serversWithUnusedKernels.flatMap((s) => s.unusedKernels)),
  );

  return (
    <div className="space-y-5">
      {/* Page Title */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">
            Security Overview
          </h1>
          <p className="mt-0.5 text-xs text-zinc-400">
            Agentless vulnerability posture across OS packages, Docker images, and Node.js dependencies.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {summary.kevCount > 0 && (
            <Link
              to="/vulnerabilities?kevOnly=true"
              className="inline-flex items-center gap-2 rounded-md border border-red-500/45 bg-red-500/15 px-2.5 py-1 text-[11px] font-medium text-red-200 transition-colors hover:border-red-400/70 hover:bg-red-500/20"
            >
              <KevBadge />
              <span>
                {summary.kevCount} actively exploited{' '}
                {summary.kevCount === 1 ? 'CVE' : 'CVEs'}
              </span>
              <ArrowRight className="h-3 w-3 text-red-300" />
            </Link>
          )}
          {summary.ignoredCount > 0 && (
            <span className="rounded-md border border-[#222226] bg-[#111113] px-2.5 py-1 text-[11px] text-zinc-400">
              {summary.ignoredCount} suppressed finding(s) hidden
            </span>
          )}
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-zinc-400">
                Critical & High
              </span>
              <ShieldAlert className="h-4 w-4 text-[#ef4444]" />
            </div>
            <div className="mt-2 flex items-baseline gap-2.5">
              <span className="font-mono text-2xl font-bold text-zinc-100">
                {counts.critical + counts.high}
              </span>
              <span className="text-xs text-red-400">
                {counts.critical} crit
              </span>
              <span className="text-xs text-orange-400">
                {counts.high} high
              </span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-zinc-400">
                Fixable Open CVEs
              </span>
              <Wrench className="h-4 w-4 text-[#05d7a0]" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="font-mono text-2xl font-bold text-zinc-100">
                {counts.fixable}
              </span>
              <span className="text-xs text-zinc-500">
                of {counts.total} total open
              </span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-zinc-400">
                Managed Servers
              </span>
              <Server className="h-4 w-4 text-zinc-400" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="font-mono text-2xl font-bold text-zinc-100">
                {summary.serversTotal}
              </span>
              <span className="text-xs text-[#05d7a0]">
                {summary.serversOnline} online
              </span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-zinc-400">
                Pinned Targets
              </span>
              <Crosshair className="h-4 w-4 text-zinc-400" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="font-mono text-2xl font-bold text-zinc-100">
                {summary.pinnedTargets}
              </span>
              <span className="text-xs text-zinc-500">
                {summary.pinnedByLayer.os} OS · {summary.pinnedByLayer.docker} Docker ·{' '}
                {summary.pinnedByLayer.nodejs} Node.js
              </span>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Unused Old Kernel Maintenance Summary */}
      {serversWithUnusedKernels.length > 0 && (
        <UnusedKernelBanner
          kernels={allUnusedKernels}
          serverLabel={serversWithUnusedKernels.map((s) => s.name).join(', ')}
          dismissKey={`fleet::${serversWithUnusedKernels
            .map((s) => `${s.id}:${[...s.unusedKernels].sort().join(',')}`)
            .sort()
            .join('|')}`}
        />
      )}

      {/* Empty onboarding banner if no servers yet */}
      {summary.serversTotal === 0 && (
        <Card className="border-[#10b981]/30">
          <CardContent className="flex flex-col items-start justify-between gap-4 p-5 sm:flex-row sm:items-center">
            <div className="space-y-1">
              <h2 className="text-sm font-semibold text-zinc-100">
                Connect your first Linux VPS in 30 seconds
              </h2>
              <p className="text-xs text-zinc-400">
                No agents or Trivy installations needed on target servers. Add SSH credentials, discover OS/Docker/Node.js targets, and run a scan.
              </p>
            </div>
            <Button onClick={openAddServer}>
              <Plus className="h-4 w-4" />
              Add Server
            </Button>
          </CardContent>
        </Card>
      )}

      {/* Main Grid: Top Findings + Server Fleet Health */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        {/* Top Priority Vulnerabilities */}
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Priority Open Vulnerabilities</CardTitle>
            <Link
              to="/vulnerabilities"
              className="inline-flex items-center gap-1 text-xs font-medium text-[#05d7a0] hover:underline"
            >
              Explore all
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </CardHeader>
          <div className="divide-y divide-[#222226]">
            {data.topCritical.length === 0 ? (
              summary.serversTotal === 0 || summary.scansTotal === 0 ? (
                <div className="flex flex-col items-center justify-center py-12 text-center">
                  <Shield className="h-8 w-8 text-zinc-600" />
                  <p className="mt-2 text-xs font-medium text-zinc-300">
                    No scans run yet
                  </p>
                  <p className="mt-1 text-[11px] text-zinc-500">
                    Connect a VPS and run your first scan to see prioritized CVEs.
                  </p>
                </div>
              ) : (
                <div className="flex flex-col items-center justify-center py-12 text-center">
                  <ShieldCheck className="h-8 w-8 text-[#10b981]" />
                  <p className="mt-2 text-xs font-medium text-zinc-200">
                    No open vulnerabilities detected
                  </p>
                  <p className="mt-1 text-[11px] text-zinc-500">
                    Your scanned servers are currently clean.
                  </p>
                </div>
              )
            ) : (
              data.topCritical.map((vuln) => (
                <button
                  key={vuln.id}
                  type="button"
                  onClick={() => setSelectedVuln(vuln)}
                  className="flex w-full items-center justify-between gap-4 px-4 py-3 text-left transition-colors hover:bg-[#18181b]"
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={vuln.severity} />
                      <span className="font-mono text-xs font-semibold text-zinc-100">
                        {vuln.cveId}
                      </span>
                      {vuln.isKev && (
                        <KevBadge
                          dueDate={vuln.kevDueDate}
                          knownRansomware={vuln.knownRansomware}
                        />
                      )}
                      <LayerBadge layer={vuln.layer} />
                      {vuln.isFixable && (
                        <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] font-medium text-[#05d7a0]">
                          Fixable
                        </span>
                      )}
                    </div>
                    <p className="truncate text-xs text-zinc-400">
                      <span className="font-mono text-zinc-200">
                        {vuln.pkgName}
                      </span>
                      {vuln.affectedPackages.length > 1 && (
                        <span className="ml-1.5 rounded border border-[#27272a] bg-[#18181b] px-1 py-0.5 font-mono text-[10px] text-zinc-400">
                          +{vuln.affectedPackages.length - 1} pkgs
                        </span>
                      )}{' '}
                      <span className="font-mono text-zinc-500">
                        {vuln.installedVersion}
                      </span>
                      {vuln.fixedVersion && (
                        <>
                          {' → '}
                          <span className="font-mono text-[#05d7a0]">
                            {vuln.fixedVersion}
                          </span>
                        </>
                      )}{' '}
                      · <span className="text-zinc-300">{vuln.serverName}</span> ·{' '}
                      <span className="text-zinc-400">{vuln.targetName}</span>
                    </p>
                  </div>
                  {vuln.cvssScore !== null && (
                    <span className="shrink-0 font-mono text-xs text-zinc-400">
                      {vuln.cvssScore.toFixed(1)}
                    </span>
                  )}
                </button>
              ))
            )}
          </div>
        </Card>

        {/* Fleet Health */}
        <Card>
          <CardHeader>
            <CardTitle>Fleet Posture</CardTitle>
            <Link
              to="/servers"
              className="inline-flex items-center gap-1 text-xs font-medium text-[#05d7a0] hover:underline"
            >
              Manage
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </CardHeader>
          <div className="divide-y divide-[#222226]">
            {data.serverHealth.length === 0 ? (
              <div className="py-12 text-center text-xs text-zinc-500">
                No servers added yet.
              </div>
            ) : (
              data.serverHealth.map((srv) => (
                <div
                  key={srv.id}
                  className="flex items-center justify-between gap-3 px-4 py-3"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="truncate text-xs font-semibold text-zinc-100">
                        {srv.name}
                      </span>
                      <ConnectionStatusBadge status={srv.connectionStatus} />
                      {srv.hostKeyMismatch && (
                        <HostKeyMismatchBadge
                          expected={srv.hostKeyFingerprint}
                          received={srv.hostKeyMismatchFingerprint}
                          compact
                        />
                      )}
                      {srv.rebootRequired && (
                        <RebootRequiredBadge
                          pkgs={srv.rebootRequiredPkgs}
                          compact
                        />
                      )}
                    </div>
                    <p className="mt-0.5 truncate font-mono text-[11px] text-zinc-500">
                      {srv.host} · {srv.pinnedTargets} targets
                    </p>
                  </div>

                  <div className="flex shrink-0 items-center gap-1.5 font-mono text-[11px]">
                    {!srv.lastScannedAt ? (
                      <NotScannedBadge />
                    ) : srv.counts.total === 0 ? (
                      <SeverityBadge severity="CLEAN" />
                    ) : (
                      <>
                        {srv.counts.critical > 0 && (
                          <span className="rounded border border-red-500/30 bg-red-500/10 px-1.5 py-0.5 text-red-400">
                            {srv.counts.critical}C
                          </span>
                        )}
                        {srv.counts.high > 0 && (
                          <span className="rounded border border-orange-500/30 bg-orange-500/10 px-1.5 py-0.5 text-orange-400">
                            {srv.counts.high}H
                          </span>
                        )}
                        {srv.counts.critical === 0 && srv.counts.high === 0 && (
                          <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-amber-400">
                            {srv.counts.total}
                          </span>
                        )}
                      </>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </Card>
      </div>

      {/* Recent Scans */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-[#05d7a0]" />
            <CardTitle>Recent Scans</CardTitle>
          </div>
          <Link
            to="/scans"
            className="inline-flex items-center gap-1 text-xs font-medium text-[#05d7a0] hover:underline"
          >
            All scans
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </CardHeader>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#222226] text-[10px] uppercase tracking-wider text-zinc-500">
                <th className="px-4 py-2.5 font-medium">Scan</th>
                <th className="px-4 py-2.5 font-medium">Server</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
                <th className="px-4 py-2.5 font-medium">Findings</th>
                <th className="px-4 py-2.5 font-medium">Diff</th>
                <th className="px-4 py-2.5 font-medium">Duration</th>
                <th className="px-4 py-2.5 font-medium text-right">When</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#222226]">
              {data.recentScans.length === 0 ? (
                <tr>
                  <td
                    colSpan={7}
                    className="px-4 py-8 text-center text-zinc-500"
                  >
                    No scans executed yet.
                  </td>
                </tr>
              ) : (
                data.recentScans.map((scan) => (
                  <tr
                    key={scan.id}
                    className="transition-colors hover:bg-[#18181b]"
                  >
                    <td className="px-4 py-2.5 font-mono">
                      <Link
                        to={`/scans/${scan.id}`}
                        className="font-semibold text-[#05d7a0] hover:underline"
                      >
                        #{scan.id}
                      </Link>
                    </td>
                    <td className="px-4 py-2.5 font-medium text-zinc-200">
                      {scan.serverName}
                      {scan.targetName && (
                        <span className="ml-1.5 text-zinc-500">
                          · {scan.targetName}
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-2.5">
                      <ScanStatusBadge status={scan.status} />
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px]">
                      <span className="text-red-400">{scan.criticalCount}C</span>{' '}
                      <span className="text-orange-400">{scan.highCount}H</span>{' '}
                      <span className="text-amber-400">{scan.mediumCount}M</span>{' '}
                      <span className="text-zinc-500">{scan.lowCount}L</span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px]">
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
                    <td className="px-4 py-2.5 font-mono text-zinc-400">
                      {formatDuration(scan.durationMs)}
                    </td>
                    <td className="px-4 py-2.5 text-right text-zinc-400">
                      {formatRelativeTime(scan.createdAt)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Card>

      <VulnerabilityDrawer
        vulnerability={selectedVuln}
        onClose={() => setSelectedVuln(null)}
      />
    </div>
  );
}
