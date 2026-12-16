import * as React from 'react';
import { useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  ArrowRight,
  ArrowUpDown,
  ChevronDown,
  EyeOff,
  Flame,
  Search,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import type { VulnerabilityDto } from '@shielddeck/shared';
import { LayerBadge } from '@/components/layer-badge';
import { KevBadge, SeverityBadge } from '@/components/severity-badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { LoadingSpinner } from '@/components/ui/loading-spinner';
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
import { VulnerabilityDrawer } from '@/components/vulnerability-drawer';
import { api } from '@/lib/api';
import { cn, formatRelativeTime } from '@/lib/utils';

type VulnSort = 'severity' | 'cvss' | 'newest' | 'package' | 'cve';

const SORT_LABELS: Record<VulnSort, string> = {
  severity: 'Severity',
  cvss: 'CVSS Score',
  newest: 'First Seen',
  package: 'Package (A-Z)',
  cve: 'CVE ID',
};

export function VulnerabilitiesPage() {
  const [searchParams] = useSearchParams();

  const [search, setSearch] = React.useState('');
  const [serverId, setServerId] = React.useState(
    searchParams.get('serverId') || 'all',
  );
  const targetIdParam = searchParams.get('targetId');
  const [layer, setLayer] = React.useState('all');
  const [severity, setSeverity] = React.useState('all');
  const [fixableOnly, setFixableOnly] = React.useState(true);
  const [kevOnly, setKevOnly] = React.useState(
    searchParams.get('kevOnly') === 'true',
  );
  const [ignoredOnly, setIgnoredOnly] = React.useState(false);
  const [sortBy, setSortBy] = React.useState<VulnSort>('severity');
  const [page, setPage] = React.useState(1);
  const [selectedVuln, setSelectedVuln] =
    React.useState<VulnerabilityDto | null>(null);

  const serversQuery = useQuery({
    queryKey: ['servers'],
    queryFn: api.servers.list,
  });

  const vulnsQuery = useQuery({
    queryKey: [
      'vulnerabilities',
      search,
      serverId,
      targetIdParam,
      layer,
      severity,
      fixableOnly,
      kevOnly,
      ignoredOnly,
      sortBy,
      page,
    ],
    queryFn: () =>
      api.vulnerabilities.list({
        search: search.trim() || undefined,
        serverId: serverId !== 'all' ? Number(serverId) : null,
        targetId: targetIdParam ? Number(targetIdParam) : null,
        layer,
        severity,
        fixableOnly: ignoredOnly ? false : fixableOnly,
        kevOnly,
        ignoredOnly,
        sortBy,
        page,
        pageSize: 50,
      }),
  });

  React.useEffect(() => {
    setPage(1);
  }, [search, serverId, layer, severity, fixableOnly, kevOnly, ignoredOnly, sortBy]);

  const data = vulnsQuery.data;
  const items = data?.items ?? [];
  const summary = data?.summary;
  const totalPages = data ? Math.max(1, Math.ceil(data.total / data.pageSize)) : 1;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">
            Vulnerabilities
          </h1>
          <p className="mt-0.5 text-xs text-zinc-400">
            Unified CVE explorer across all servers and layers. Click any finding for one-click remediation commands.
          </p>
        </div>

        {summary && (
          <div className="flex flex-wrap items-center gap-1.5">
            {summary.kev > 0 && (
              <button
                type="button"
                onClick={() => setKevOnly((prev) => !prev)}
                className="cursor-pointer transition-opacity hover:opacity-90"
              >
                <KevBadge count={summary.kev} className="rounded-full px-2 py-1 text-[11px]" />
              </button>
            )}
            <button
              type="button"
              onClick={() =>
                setSeverity(severity === 'CRITICAL' ? 'all' : 'CRITICAL')
              }
              className="cursor-pointer transition-opacity hover:opacity-90"
            >
              <SeverityBadge severity="CRITICAL" count={summary.critical} />
            </button>
            <button
              type="button"
              onClick={() => setSeverity(severity === 'HIGH' ? 'all' : 'HIGH')}
              className="transition-opacity hover:opacity-90"
            >
              <SeverityBadge severity="HIGH" count={summary.high} />
            </button>
            <button
              type="button"
              onClick={() =>
                setSeverity(severity === 'MEDIUM' ? 'all' : 'MEDIUM')
              }
              className="transition-opacity hover:opacity-90"
            >
              <SeverityBadge severity="MEDIUM" count={summary.medium} />
            </button>
            <button
              type="button"
              onClick={() => setSeverity(severity === 'LOW' ? 'all' : 'LOW')}
              className="transition-opacity hover:opacity-90"
            >
              <SeverityBadge severity="LOW" count={summary.low} />
            </button>
            {summary.unknown > 0 && (
              <button
                type="button"
                onClick={() =>
                  setSeverity(severity === 'UNKNOWN' ? 'all' : 'UNKNOWN')
                }
                className="transition-opacity hover:opacity-90"
              >
                <SeverityBadge severity="UNKNOWN" count={summary.unknown} />
              </button>
            )}
          </div>
        )}
      </div>

      {/* Standardized h-9 Single-Row Fixed-Width Filter Toolbar */}
      <div className="flex flex-wrap items-center gap-2 xl:flex-nowrap">
        <div className="relative min-w-[150px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-zinc-500" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search CVE, package, project..."
            className="h-9 pl-9 text-xs"
          />
        </div>

        <div className="w-[132px] shrink-0">
          <Select value={serverId} onValueChange={setServerId}>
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

        <div className="w-[116px] shrink-0">
          <Select value={layer} onValueChange={setLayer}>
            <SelectTrigger>
              <SelectValue placeholder="All Layers" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All Layers</SelectItem>
              <SelectItem value="os">OS Packages</SelectItem>
              <SelectItem value="docker">Docker</SelectItem>
              <SelectItem value="nodejs">Node.js</SelectItem>
            </SelectContent>
          </Select>
        </div>

        <div className="w-[128px] shrink-0">
          <Select value={severity} onValueChange={setSeverity}>
            <SelectTrigger>
              <SelectValue placeholder="All Severities" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All Severities</SelectItem>
              <SelectItem value="CRITICAL">Critical</SelectItem>
              <SelectItem value="HIGH">High</SelectItem>
              <SelectItem value="MEDIUM">Medium</SelectItem>
              <SelectItem value="LOW">Low</SelectItem>
              <SelectItem value="UNKNOWN">Unknown</SelectItem>
            </SelectContent>
          </Select>
        </div>

        {/* Fixable Only Toggle (h-9, Default ON) */}
        <InfoTooltip
          content={
            ignoredOnly
              ? 'All ignored findings are shown while Ignored filter is active'
              : 'Show only vulnerabilities with an available upstream fix'
          }
        >
          <label
            className={cn(
              'flex h-9 shrink-0 cursor-pointer select-none items-center gap-2 whitespace-nowrap rounded-md border border-[#222226] bg-[#09090b] px-2.5 text-xs text-zinc-200 transition-colors hover:border-[#2e2e34]',
              ignoredOnly && 'opacity-55',
            )}
          >
            <Switch
              checked={fixableOnly}
              disabled={ignoredOnly}
              onCheckedChange={setFixableOnly}
            />
            <span>Fixable only</span>
          </label>
        </InfoTooltip>

        {/* CISA KEV Only Filter Toggle (h-9) */}
        <InfoTooltip content="Filter to CISA Known Exploited Vulnerabilities only">
          <button
            type="button"
            onClick={() => setKevOnly((prev) => !prev)}
            className={cn(
              'inline-flex h-9 shrink-0 cursor-pointer items-center gap-1.5 whitespace-nowrap rounded-md border px-2.5 text-xs font-medium transition-colors',
              kevOnly
                ? 'border-red-500/50 bg-red-500/15 text-red-300'
                : 'border-[#222226] bg-[#09090b] text-zinc-400 hover:border-[#2e2e34] hover:text-zinc-200',
            )}
          >
            <Flame className={cn('h-3.5 w-3.5 shrink-0', kevOnly ? 'text-amber-400' : 'text-zinc-500')} />
            <span>KEV only</span>
            {summary && summary.kev > 0 && (
              <span className="rounded bg-red-500/20 px-1.5 py-0.5 font-mono text-[10px] text-red-300">
                {summary.kev}
              </span>
            )}
          </button>
        </InfoTooltip>

        {/* Ignored Only Toggle (h-9) */}
        <InfoTooltip content="Show only ignored and acknowledged findings">
          <button
            type="button"
            onClick={() => setIgnoredOnly((prev) => !prev)}
            className={cn(
              'inline-flex h-9 shrink-0 cursor-pointer items-center gap-1.5 whitespace-nowrap rounded-md border px-2.5 text-xs font-medium transition-colors',
              ignoredOnly
                ? 'border-amber-500/45 bg-amber-500/15 text-amber-300'
                : 'border-[#222226] bg-[#09090b] text-zinc-400 hover:border-[#2e2e34] hover:text-zinc-200',
            )}
          >
            <EyeOff className="h-3.5 w-3.5 shrink-0" />
            <span>Ignored</span>
            {(data?.ignoredCount ?? 0) > 0 && (
              <span className="rounded bg-amber-500/20 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                {data?.ignoredCount}
              </span>
            )}
          </button>
        </InfoTooltip>

        {/* Fixed-Width Sort DropdownMenu (h-9) */}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              variant="outline"
              className="group h-9 w-[158px] shrink-0 justify-between gap-1.5 px-2.5 text-xs font-normal"
            >
              <span className="flex min-w-0 items-center gap-1.5">
                <ArrowUpDown className="h-3.5 w-3.5 shrink-0 text-zinc-400" />
                <span className="truncate">Sort: {SORT_LABELS[sortBy]}</span>
              </span>
              <ChevronDown className="h-3.5 w-3.5 shrink-0 text-zinc-400 transition-transform duration-200 group-data-[state=open]:rotate-180 group-data-[state=open]:text-[#05d7a0]" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuLabel>Sort Findings By</DropdownMenuLabel>
            <DropdownMenuRadioGroup
              value={sortBy}
              onValueChange={(v) => setSortBy(v as VulnSort)}
            >
              <DropdownMenuRadioItem value="severity">
                Severity
              </DropdownMenuRadioItem>
              <DropdownMenuRadioItem value="cvss">
                CVSS Score
              </DropdownMenuRadioItem>
              <DropdownMenuRadioItem value="newest">
                First Seen
              </DropdownMenuRadioItem>
              <DropdownMenuRadioItem value="package">
                Package (A-Z)
              </DropdownMenuRadioItem>
              <DropdownMenuRadioItem value="cve">CVE ID</DropdownMenuRadioItem>
            </DropdownMenuRadioGroup>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>

      {/* Unified CVE Table */}
      <Card>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#222226] text-[10px] uppercase tracking-wider text-zinc-500">
                <th className="px-4 py-2.5 font-medium">Severity</th>
                <th className="px-4 py-2.5 font-medium">CVE ID</th>
                <th className="px-4 py-2.5 font-medium">Package</th>
                <th className="px-4 py-2.5 font-medium">Installed → Fixed</th>
                <th className="px-4 py-2.5 font-medium">Server / Target</th>
                <th className="px-4 py-2.5 font-medium">Layer</th>
                <th className="px-4 py-2.5 font-medium text-right">CVSS</th>
                <th className="px-4 py-2.5 font-medium text-right">Detected</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#222226]">
              {vulnsQuery.isLoading || !data ? (
                <tr>
                  <td colSpan={8} className="px-4 py-6">
                    <LoadingSpinner label="Loading vulnerabilities..." />
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-14 text-center">
                    {(data?.completedScans ?? 0) === 0 ? (
                      <>
                        <Shield className="mx-auto h-8 w-8 text-zinc-600" />
                        <p className="mt-2 font-medium text-zinc-300">
                          No scan data yet
                        </p>
                        <p className="mt-1 text-[11px] text-zinc-500">
                          Add a server and run a scan to explore CVEs.
                        </p>
                      </>
                    ) : ignoredOnly ? (
                      <>
                        <EyeOff className="mx-auto h-8 w-8 text-zinc-600" />
                        <p className="mt-2 font-medium text-zinc-200">
                          No ignored vulnerabilities
                        </p>
                        <p className="mt-1 text-[11px] text-zinc-500">
                          Findings you ignore or acknowledge from the detail drawer will appear here.
                        </p>
                      </>
                    ) : (
                      <>
                        <ShieldCheck className="mx-auto h-8 w-8 text-[#10b981]" />
                        <p className="mt-2 font-medium text-zinc-200">
                          No matching vulnerabilities
                        </p>
                        <p className="mt-1 text-[11px] text-zinc-500">
                          {fixableOnly
                            ? 'Try turning off "Fixable only" to inspect unpatched advisories as well.'
                            : 'Adjust your filters or run a new scan.'}
                        </p>
                      </>
                    )}
                  </td>
                </tr>
              ) : (
                items.map((vuln) => (
                  <tr
                    key={vuln.id}
                    onClick={() => setSelectedVuln(vuln)}
                    className="cursor-pointer transition-colors hover:bg-[#18181b]"
                  >
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-1.5">
                        <SeverityBadge severity={vuln.severity} />
                        {vuln.ignore && (
                          <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-400">
                            {vuln.ignore.status}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono font-semibold text-zinc-100">
                      <div className="flex items-center gap-1.5">
                        <span>{vuln.cveId}</span>
                        {vuln.isKev && (
                          <KevBadge
                            dueDate={vuln.kevDueDate}
                            knownRansomware={vuln.knownRansomware}
                          />
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-mono font-medium text-zinc-200">
                          {vuln.pkgName}
                        </span>
                        {vuln.affectedPackages.length > 1 && (
                          <InfoTooltip
                            content={
                              <div className="space-y-1">
                                <p className="font-semibold text-zinc-200">
                                  Affected packages ({vuln.affectedPackages.length})
                                </p>
                                <div className="space-y-0.5 font-mono text-[10.5px] text-zinc-400">
                                  {vuln.affectedPackages.slice(0, 6).map((p, i) => (
                                    <div key={`${p.pkgName}-${i}`} className="truncate">
                                      • {p.pkgName}
                                    </div>
                                  ))}
                                  {vuln.affectedPackages.length > 6 && (
                                    <div className="text-zinc-500">
                                      +{vuln.affectedPackages.length - 6} more
                                    </div>
                                  )}
                                </div>
                              </div>
                            }
                          >
                            <span className="rounded border border-[#27272a] bg-[#18181b] px-1.5 py-0.5 font-mono text-[10px] font-medium text-zinc-400">
                              +{vuln.affectedPackages.length - 1} pkgs
                            </span>
                          </InfoTooltip>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px]">
                      <div className="flex items-center gap-1.5">
                        <span className="text-zinc-400">
                          {vuln.installedVersion}
                        </span>
                        <ArrowRight className="h-3 w-3 shrink-0 text-zinc-600" />
                        {vuln.fixedVersion ? (
                          <span className="text-[#05d7a0]">
                            {vuln.fixedVersion}
                          </span>
                        ) : (
                          <span className="text-zinc-600">unpatched</span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="max-w-[220px]">
                        <p className="truncate font-medium text-zinc-200">
                          {vuln.serverName}
                        </p>
                        <p className="truncate text-[11px] text-zinc-500">
                          {vuln.targetName}
                        </p>
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <LayerBadge layer={vuln.layer} />
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-zinc-300">
                      {vuln.cvssScore !== null ? vuln.cvssScore.toFixed(1) : '—'}
                    </td>
                    <td className="px-4 py-3 text-right text-zinc-400">
                      {formatRelativeTime(vuln.firstSeenAt)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        {data && data.total > 0 && (
          <div className="flex items-center justify-between border-t border-[#222226] px-4 py-3 text-xs text-zinc-400">
            <span>
              Showing {(data.page - 1) * data.pageSize + 1}–
              {Math.min(data.page * data.pageSize, data.total)} of {data.total}{' '}
              finding(s)
            </span>
            <div className="flex items-center gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                Previous
              </Button>
              <span className="font-mono text-zinc-300">
                {page} / {totalPages}
              </span>
              <Button
                size="sm"
                variant="outline"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              >
                Next
              </Button>
            </div>
          </div>
        )}
      </Card>

      <VulnerabilityDrawer
        vulnerability={selectedVuln}
        onClose={() => setSelectedVuln(null)}
      />
    </div>
  );
}
