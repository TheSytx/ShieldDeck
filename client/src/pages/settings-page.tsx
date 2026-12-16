import * as React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  CheckCircle2,
  Clock,
  Database,
  ExternalLink,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  Tag,
} from 'lucide-react';
import { RegistryCredentialsCard } from '@/components/registry-credentials-card';
import { Button } from '@/components/ui/button';
import { LoadingSpinner } from '@/components/ui/loading-spinner';
import { Spinner } from '@/components/ui/spinner';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { useToast } from '@/components/ui/toast';
import { api } from '@/lib/api';
import { formatDateTime } from '@/lib/utils';

export function SettingsPage() {
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const settingsQuery = useQuery({
    queryKey: ['settings'],
    queryFn: api.settings.get,
  });

  const versionQuery = useQuery({
    queryKey: ['system-version'],
    queryFn: () => api.system.version(false),
  });

  const [globalEnabled, setGlobalEnabled] = React.useState(false);
  const [globalCron, setGlobalCron] = React.useState('0 3 * * *');
  const [ignoreUnfixedCves, setIgnoreUnfixedCves] = React.useState(true);
  const [retentionDays, setRetentionDays] = React.useState('90');

  const [currentPassword, setCurrentPassword] = React.useState('');
  const [newPassword, setNewPassword] = React.useState('');
  const [checkingUpdate, setCheckingUpdate] = React.useState(false);

  React.useEffect(() => {
    if (!settingsQuery.data) return;
    setGlobalEnabled(settingsQuery.data.globalScheduleEnabled);
    setGlobalCron(settingsQuery.data.globalScheduleCron);
    setIgnoreUnfixedCves(settingsQuery.data.ignoreUnfixedCves);
    setRetentionDays(String(settingsQuery.data.retentionDays));
  }, [settingsQuery.data]);

  const saveSettingsMutation = useMutation({
    mutationFn: () =>
      api.settings.update({
        globalScheduleEnabled: globalEnabled,
        globalScheduleCron: globalCron.trim(),
        ignoreUnfixedCves,
        retentionDays: Number(retentionDays) || 90,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      toast({
        variant: 'success',
        title: 'Settings saved',
        description: 'Scan policy and global scheduler updated.',
      });
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Failed to save settings',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const toggleIgnoreUnfixedMutation = useMutation({
    mutationFn: (enabled: boolean) =>
      api.settings.update({ ignoreUnfixedCves: enabled }),
    onSuccess: (updated) => {
      setIgnoreUnfixedCves(updated.ignoreUnfixedCves);
      queryClient.setQueryData(['settings'], updated);
      toast({
        variant: 'success',
        title: updated.ignoreUnfixedCves
          ? 'Ignore Unfixed CVEs enabled'
          : 'Ignore Unfixed CVEs disabled',
        description: updated.ignoreUnfixedCves
          ? 'Future scans will only record vulnerabilities with an available upstream fix.'
          : 'Future scans will also record unfixable/deferred OS advisories.',
      });
    },
    onError: (err) => {
      if (settingsQuery.data) {
        setIgnoreUnfixedCves(settingsQuery.data.ignoreUnfixedCves);
      }
      toast({
        variant: 'error',
        title: 'Failed to update scan policy',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const refreshTrivyMutation = useMutation({
    mutationFn: api.settings.refreshTrivyDb,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      toast({
        variant: 'success',
        title: 'Trivy DB updated',
        description: 'Local vulnerability cache is now up to date.',
      });
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Trivy DB update failed',
        description: err instanceof Error ? err.message : 'Trivy CLI error',
      });
    },
  });

  const passwordMutation = useMutation({
    mutationFn: () =>
      api.auth.changePassword({ currentPassword, newPassword }),
    onSuccess: () => {
      setCurrentPassword('');
      setNewPassword('');
      toast({
        variant: 'success',
        title: 'Password updated',
        description: 'Your administrator password has been changed.',
      });
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Password change failed',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const handleCheckUpdates = async () => {
    setCheckingUpdate(true);
    try {
      const info = await api.system.version(true);
      queryClient.setQueryData(['system-version'], info);
      toast({
        variant: 'info',
        title: info.updateAvailable
          ? `Update available: v${info.latestVersion}`
          : 'You are on the latest version',
      });
    } catch {
      toast({ variant: 'error', title: 'Could not check for updates' });
    } finally {
      setCheckingUpdate(false);
    }
  };

  const version = versionQuery.data;
  const settings = settingsQuery.data;

  if (settingsQuery.isLoading || !settings) {
    return (
      <div className="space-y-5">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">
            Settings
          </h1>
          <p className="mt-0.5 text-xs text-zinc-400">
            Configure scan policy, global scheduled scans, central Trivy & CISA KEV feeds, account security, and version updates.
          </p>
        </div>
        <Card>
          <CardContent className="p-0">
            <LoadingSpinner label="Loading settings..." className="py-24" />
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-zinc-100">
          Settings
        </h1>
        <p className="mt-0.5 text-xs text-zinc-400">
          Configure scan policy, global scheduled scans, central Trivy & CISA KEV feeds, account security, and version updates.
        </p>
      </div>

      {/* Scan Policy */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-[#05d7a0]" />
            <div>
              <CardTitle>Scan Policy</CardTitle>
              <CardDescription>
                Control noise filtering and vulnerability recording behavior during Trivy scans.
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <div className="flex items-center justify-between gap-4 rounded-md border border-[#222226] bg-[#09090b] px-3.5 py-3">
            <div className="space-y-0.5">
              <p className="text-xs font-medium text-zinc-200">
                Ignore Unfixed CVEs
              </p>
              <p className="text-[11px] text-zinc-400">
                Only record vulnerabilities that have an available upstream fix. Disable to also track unfixable/deferred OS advisories.
              </p>
            </div>
            <Switch
              checked={ignoreUnfixedCves}
              disabled={toggleIgnoreUnfixedMutation.isPending}
              onCheckedChange={(checked) => {
                setIgnoreUnfixedCves(checked);
                toggleIgnoreUnfixedMutation.mutate(checked);
              }}
            />
          </div>
        </CardContent>
      </Card>

      {/* Private Registry Credentials */}
      <RegistryCredentialsCard />

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {/* Global Cron Scheduler */}
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Clock className="h-4 w-4 text-[#05d7a0]" />
              <div>
                <CardTitle>Global Scan Schedule</CardTitle>
                <CardDescription>
                  Automatically enqueue a sequential fleet scan using cron syntax.
                </CardDescription>
              </div>
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex items-center justify-between rounded-md border border-[#222226] bg-[#09090b] px-3 py-2.5">
              <div>
                <p className="text-xs font-medium text-zinc-200">
                  Enable Global Schedule
                </p>
                <p className="text-[11px] text-zinc-500">
                  Scans all servers sequentially in FIFO order.
                </p>
              </div>
              <Switch
                checked={globalEnabled}
                onCheckedChange={setGlobalEnabled}
              />
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  Cron Expression
                </label>
                <Input
                  value={globalCron}
                  onChange={(e) => setGlobalCron(e.target.value)}
                  placeholder="0 3 * * *"
                  className="font-mono text-xs"
                />
              </div>
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  Retention (days)
                </label>
                <Input
                  type="number"
                  min={7}
                  max={365}
                  value={retentionDays}
                  onChange={(e) => setRetentionDays(e.target.value)}
                  className="font-mono text-xs"
                />
              </div>
            </div>

            <div className="flex flex-wrap gap-1.5">
              {[
                { label: 'Daily 03:00', cron: '0 3 * * *' },
                { label: 'Every 12h', cron: '0 */12 * * *' },
                { label: 'Weekly Sun 04:00', cron: '0 4 * * 0' },
              ].map((preset) => (
                <button
                  key={preset.cron}
                  type="button"
                  onClick={() => setGlobalCron(preset.cron)}
                  className="rounded border border-[#222226] bg-[#09090b] px-2 py-1 text-[11px] text-zinc-400 transition-colors hover:border-[#2e2e34] hover:text-zinc-100"
                >
                  {preset.label}
                </button>
              ))}
            </div>

            <div className="flex justify-end">
              <Button
                onClick={() => saveSettingsMutation.mutate()}
                disabled={saveSettingsMutation.isPending}
              >
                {saveSettingsMutation.isPending ? 'Saving...' : 'Save Schedule'}
              </Button>
            </div>
          </CardContent>
        </Card>

        {/* Trivy Engine & Cache */}
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Database className="h-4 w-4 text-[#05d7a0]" />
              <div>
                <CardTitle>Trivy Engine & DB Cache</CardTitle>
                <CardDescription>
                  Shared vulnerability database refreshed automatically every 6 hours.
                </CardDescription>
              </div>
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2 rounded-md border border-[#222226] bg-[#09090b] p-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-zinc-400">Trivy CLI Version</span>
                <span className="font-mono text-zinc-200">
                  {settings?.trivyVersion ?? 'Not detected locally'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-zinc-400">Last DB Refresh</span>
                <span className="font-mono text-zinc-200">
                  {formatDateTime(settings?.trivyDbUpdatedAt)}
                </span>
              </div>
              <div className="flex items-center justify-between gap-4">
                <span className="shrink-0 text-zinc-400">Cache Directory</span>
                <span className="truncate font-mono text-[11px] text-zinc-400">
                  {settings.trivyCacheDir ?? '/app/data/trivy-cache'}
                </span>
              </div>
              <div className="flex items-center justify-between border-t border-[#222226] pt-2">
                <span className="text-zinc-400">CISA KEV Catalog</span>
                <span className="font-mono text-zinc-200">
                  {settings.cisaKevCount > 0
                    ? `${settings.cisaKevCount} CVEs (${formatDateTime(settings.cisaKevUpdatedAt)})`
                    : 'Syncing in background...'}
                </span>
              </div>
            </div>

            <div className="flex justify-end">
              <Button
                variant="secondary"
                disabled={refreshTrivyMutation.isPending}
                onClick={() => refreshTrivyMutation.mutate()}
              >
                {refreshTrivyMutation.isPending ? (
                  <Spinner />
                ) : (
                  <RefreshCw className="h-3.5 w-3.5 shrink-0 text-[#05d7a0]" />
                )}
                Refresh Trivy DB Now
              </Button>
            </div>
          </CardContent>
        </Card>

        {/* Version & Updates */}
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Tag className="h-4 w-4 text-[#05d7a0]" />
              <div>
                <CardTitle>Version & Updates</CardTitle>
                <CardDescription>
                  Release status cached for 6 hours (disable via DISABLE_UPDATE_CHECK=true).
                </CardDescription>
              </div>
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2 rounded-md border border-[#222226] bg-[#09090b] p-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-zinc-400">Current Version</span>
                <span className="font-mono font-semibold text-zinc-100">
                  v{version?.currentVersion ?? '1.0.0'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-zinc-400">Latest Release</span>
                <span className="font-mono text-zinc-200">
                  {version?.disabled
                    ? 'Update check disabled'
                    : version?.latestVersion
                      ? `v${version.latestVersion}`
                      : 'Up to date / unavailable'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-zinc-400">Status</span>
                {version?.updateAvailable ? (
                  <span className="inline-flex items-center gap-1.5 text-[#05d7a0] font-medium">
                    <span className="h-1.5 w-1.5 rounded-full bg-[#05d7a0]" />
                    Update available
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 text-zinc-300">
                    <CheckCircle2 className="h-3.5 w-3.5 text-[#10b981]" />
                    Current
                  </span>
                )}
              </div>
            </div>

            <div className="flex items-center justify-between gap-2">
              {version?.releaseUrl ? (
                <a
                  href={version.releaseUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 text-xs text-[#05d7a0] hover:underline"
                >
                  Release Notes
                  <ExternalLink className="h-3 w-3" />
                </a>
              ) : (
                <span />
              )}

              <Button
                variant="secondary"
                disabled={checkingUpdate || version?.disabled}
                onClick={handleCheckUpdates}
              >
                {checkingUpdate ? (
                  <Spinner />
                ) : (
                  <RefreshCw className="h-3.5 w-3.5 shrink-0" />
                )}
                Check for Updates
              </Button>
            </div>
          </CardContent>
        </Card>

        {/* Change Password */}
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-zinc-400" />
              <div>
                <CardTitle>Administrator Password</CardTitle>
                <CardDescription>
                  Update the local sign-in password for your admin account.
                </CardDescription>
              </div>
            </div>
          </CardHeader>
          <CardContent>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                passwordMutation.mutate();
              }}
              className="space-y-4"
            >
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-zinc-300">
                    Current Password
                  </label>
                  <Input
                    required
                    type="password"
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-zinc-300">
                    New Password
                  </label>
                  <Input
                    required
                    minLength={8}
                    type="password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="Minimum 8 characters"
                  />
                </div>
              </div>
              <div className="flex justify-end">
                <Button type="submit" disabled={passwordMutation.isPending}>
                  {passwordMutation.isPending ? 'Updating...' : 'Update Password'}
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
