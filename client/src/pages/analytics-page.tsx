import * as React from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { BarChart3, Server, ShieldAlert } from 'lucide-react';
import { LayerBadge } from '@/components/layer-badge';
import { KevBadge } from '@/components/severity-badge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { LoadingSpinner } from '@/components/ui/loading-spinner';
import { InfoTooltip } from '@/components/ui/tooltip';
import { api } from '@/lib/api';
import { cn } from '@/lib/utils';

export function AnalyticsPage() {
  const [days, setDays] = React.useState<7 | 30 | 90>(30);

  const analyticsQuery = useQuery({
    queryKey: ['analytics', days],
    queryFn: () => api.analytics.get(days),
  });

  const data = analyticsQuery.data;
  const breakdown = data?.severityBreakdown;
  const totalOpen = breakdown?.total ?? 0;
  const hasScans = (data?.completedScans ?? 0) > 0;

  const pct = (count: number) =>
    totalOpen > 0 ? Math.max(count > 0 ? 2 : 0, (count / totalOpen) * 100) : 0;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">
            Security Analytics
          </h1>
          <p className="mt-0.5 text-xs text-zinc-400">
            Vulnerability severity distribution, historical scan trends, and highest-risk hosts and targets.
          </p>
        </div>

        {/* Standardized h-9 Segmented Range Filter */}
        <div className="inline-flex h-9 items-center rounded-md border border-[#222226] bg-[#09090b] p-0.5">
          {([7, 30, 90] as const).map((range) => (
            <button
              key={range}
              type="button"
              onClick={() => setDays(range)}
              className={cn(
                'h-full cursor-pointer rounded px-3 text-xs font-medium transition-colors',
                days === range
                  ? 'bg-[#18181b] text-[#05d7a0]'
                  : 'text-zinc-400 hover:text-zinc-200',
              )}
            >
              {range}d
            </button>
          ))}
        </div>
      </div>

      {analyticsQuery.isLoading || !data ? (
        <Card>
          <CardContent className="p-0">
            <LoadingSpinner
              label="Loading security analytics..."
              className="py-24"
            />
          </CardContent>
        </Card>
      ) : (
        <>
          {/* Segmented Severity Distribution Bar */}
          <Card>
            <CardHeader>
              <CardTitle>Open Severity Distribution</CardTitle>
              <div className="flex items-center gap-2">
                {(breakdown?.kev ?? 0) > 0 && (
                  <KevBadge count={breakdown?.kev ?? 0} />
                )}
                <span className="font-mono text-xs text-zinc-400">
                  {!hasScans
                    ? 'No scan data yet'
                    : `${totalOpen} open (${breakdown?.fixable ?? 0} fixable)`}
                </span>
              </div>
            </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex h-3 w-full overflow-hidden rounded-full bg-[#18181b]">
            {!hasScans ? null : totalOpen === 0 ? (
              <div className="h-full w-full bg-[#10b981]" />
            ) : (
              <>
                <InfoTooltip content={`Critical: ${breakdown?.critical ?? 0}`}>
                  <div
                    style={{ width: `${pct(breakdown?.critical ?? 0)}%` }}
                    className="bg-[#ef4444]"
                  />
                </InfoTooltip>
                <InfoTooltip content={`High: ${breakdown?.high ?? 0}`}>
                  <div
                    style={{ width: `${pct(breakdown?.high ?? 0)}%` }}
                    className="bg-[#f97316]"
                  />
                </InfoTooltip>
                <InfoTooltip content={`Medium: ${breakdown?.medium ?? 0}`}>
                  <div
                    style={{ width: `${pct(breakdown?.medium ?? 0)}%` }}
                    className="bg-[#f59e0b]"
                  />
                </InfoTooltip>
                <InfoTooltip content={`Low: ${breakdown?.low ?? 0}`}>
                  <div
                    style={{ width: `${pct(breakdown?.low ?? 0)}%` }}
                    className="bg-[#71717a]"
                  />
                </InfoTooltip>
                {(breakdown?.unknown ?? 0) > 0 && (
                  <InfoTooltip content={`Unknown: ${breakdown?.unknown ?? 0}`}>
                    <div
                      style={{ width: `${pct(breakdown?.unknown ?? 0)}%` }}
                      className="bg-zinc-600"
                    />
                  </InfoTooltip>
                )}
              </>
            )}
          </div>

          <div
            className={cn(
              'grid grid-cols-2 gap-3',
              (breakdown?.unknown ?? 0) > 0
                ? 'sm:grid-cols-5'
                : 'sm:grid-cols-4',
            )}
          >
            {[
              {
                label: 'Critical',
                value: breakdown?.critical ?? 0,
                dot: 'bg-[#ef4444]',
                text: 'text-red-400',
              },
              {
                label: 'High',
                value: breakdown?.high ?? 0,
                dot: 'bg-[#f97316]',
                text: 'text-orange-400',
              },
              {
                label: 'Medium',
                value: breakdown?.medium ?? 0,
                dot: 'bg-[#f59e0b]',
                text: 'text-amber-400',
              },
              {
                label: 'Low',
                value: breakdown?.low ?? 0,
                dot: 'bg-[#71717a]',
                text: 'text-zinc-400',
              },
              ...((breakdown?.unknown ?? 0) > 0
                ? [
                    {
                      label: 'Unknown',
                      value: breakdown?.unknown ?? 0,
                      dot: 'bg-zinc-600',
                      text: 'text-zinc-500',
                    },
                  ]
                : []),
            ].map((item) => (
              <div
                key={item.label}
                className="flex items-center justify-between rounded-md border border-[#222226] bg-[#09090b] px-3 py-2"
              >
                <span className="flex items-center gap-2 text-xs text-zinc-300">
                  <span className={cn('h-2 w-2 rounded-full', item.dot)} />
                  {item.label}
                </span>
                <span className={cn('font-mono text-sm font-semibold', item.text)}>
                  {item.value}
                </span>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* Trend Chart + Layer Breakdown */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader className="flex-wrap">
            <div className="flex items-center gap-2">
              <BarChart3 className="h-4 w-4 text-[#05d7a0]" />
              <CardTitle>Vulnerability Trend ({days} Days)</CardTitle>
            </div>
            <div className="flex flex-wrap items-center gap-3 text-[11px] text-zinc-400">
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-[#ef4444]" />
                Critical
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-[#f97316]" />
                High
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-[#f59e0b]" />
                Medium
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-[#71717a]" />
                Low
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="inline-block w-3 border-t-2 border-dashed border-[#10b981]" />
                Fixable
              </span>
            </div>
          </CardHeader>
          <CardContent>
            {!data || data.trend.length === 0 ? (
              <div className="flex h-64 items-center justify-center text-xs text-zinc-500">
                Complete at least one scan to populate historical trend data.
              </div>
            ) : (
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart
                    data={data.trend}
                    margin={{ top: 8, right: 16, left: -12, bottom: 0 }}
                  >
                    <CartesianGrid stroke="#222226" strokeDasharray="3 3" />
                    <XAxis
                      dataKey="date"
                      stroke="#71717a"
                      fontSize={11}
                      tickLine={false}
                    />
                    <YAxis
                      stroke="#71717a"
                      fontSize={11}
                      tickLine={false}
                      allowDecimals={false}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#111113',
                        borderColor: '#222226',
                        borderRadius: '6px',
                        fontSize: '12px',
                        color: '#f4f4f5',
                      }}
                    />
                    <Line
                      type="monotone"
                      dataKey="critical"
                      name="Critical"
                      stroke="#ef4444"
                      strokeWidth={2}
                      dot={{ r: 3 }}
                    />
                    <Line
                      type="monotone"
                      dataKey="high"
                      name="High"
                      stroke="#f97316"
                      strokeWidth={2}
                      dot={{ r: 3 }}
                    />
                    <Line
                      type="monotone"
                      dataKey="medium"
                      name="Medium"
                      stroke="#f59e0b"
                      strokeWidth={1.75}
                      dot={{ r: 2.5 }}
                    />
                    <Line
                      type="monotone"
                      dataKey="low"
                      name="Low"
                      stroke="#71717a"
                      strokeWidth={1.5}
                      dot={{ r: 2.5 }}
                    />
                    <Line
                      type="monotone"
                      dataKey="fixable"
                      name="Fixable"
                      stroke="#10b981"
                      strokeWidth={1.75}
                      strokeDasharray="4 4"
                      dot={{ r: 2.5 }}
                    />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Layer Breakdown */}
        <Card>
          <CardHeader>
            <CardTitle>Findings by Layer</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            {(data?.layerBreakdown ?? []).map((item) => (
              <div
                key={item.layer}
                className="rounded-md border border-[#222226] bg-[#09090b] p-3 space-y-2"
              >
                <div className="flex items-center justify-between">
                  <LayerBadge layer={item.layer} />
                  <span className="font-mono text-sm font-semibold text-zinc-100">
                    {item.total}
                  </span>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-zinc-400">
                  <span className="text-red-400">{item.critical} Crit</span>
                  <span className="text-orange-400">{item.high} High</span>
                  <span className="text-amber-400">{item.medium} Med</span>
                  <span>{item.low} Low</span>
                  {item.unknown > 0 && (
                    <span className="text-zinc-500">{item.unknown} Unk</span>
                  )}
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>

      {/* Riskiest Servers & Most Vulnerable Targets */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Server className="h-4 w-4 text-zinc-400" />
              <CardTitle>Riskiest Servers</CardTitle>
            </div>
          </CardHeader>
          <div className="divide-y divide-[#222226]">
            {!data || data.riskiestServers.length === 0 ? (
              <div className="py-10 text-center text-xs text-zinc-500">
                No server risk data yet.
              </div>
            ) : (
              data.riskiestServers.map((srv) => (
                <div
                  key={srv.serverId}
                  className="flex items-center justify-between gap-3 px-4 py-3 text-xs"
                >
                  <div className="min-w-0">
                    <p className="truncate font-semibold text-zinc-100">
                      {srv.serverName}
                    </p>
                    <p className="truncate font-mono text-[11px] text-zinc-500">
                      {srv.host}
                      {srv.osName ? ` · ${srv.osName}` : ''}
                    </p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2 font-mono text-[11px]">
                    <span className="text-red-400">{srv.critical}C</span>
                    <span className="text-orange-400">{srv.high}H</span>
                    <span className="text-amber-400">{srv.medium}M</span>
                    <span className="rounded border border-[#222226] bg-[#09090b] px-2 py-0.5 text-zinc-300">
                      Score {srv.riskScore}
                    </span>
                  </div>
                </div>
              ))
            )}
          </div>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-[#f97316]" />
              <CardTitle>Most Vulnerable Targets</CardTitle>
            </div>
          </CardHeader>
          <div className="divide-y divide-[#222226]">
            {!data || data.topVulnerableTargets.length === 0 ? (
              <div className="py-10 text-center text-xs text-zinc-500">
                No vulnerable targets detected.
              </div>
            ) : (
              data.topVulnerableTargets.map((tgt) => (
                <div
                  key={tgt.targetId}
                  className="flex items-center justify-between gap-3 px-4 py-3 text-xs"
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-2">
                      <LayerBadge layer={tgt.layer} />
                      <span className="truncate font-medium text-zinc-100">
                        {tgt.targetName}
                      </span>
                    </div>
                    <p className="truncate text-[11px] text-zinc-500">
                      {tgt.serverName} · {tgt.fixable} fixable
                    </p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2 font-mono text-[11px]">
                    <span className="text-red-400">{tgt.critical}C</span>
                    <span className="text-orange-400">{tgt.high}H</span>
                    <span className="text-zinc-400">{tgt.total} total</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </Card>
      </div>
        </>
      )}
    </div>
  );
}
