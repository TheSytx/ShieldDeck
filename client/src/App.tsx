import { Navigate, Route, Routes } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { BrandLogoMark } from '@/components/brand-logo';
import { AppShell } from '@/components/layout/app-shell';
import { Spinner } from '@/components/ui/spinner';
import { useToast } from '@/components/ui/toast';
import { api } from '@/lib/api';
import { useLiveEvents } from '@/lib/sse-client';
import { AnalyticsPage } from '@/pages/analytics-page';
import { DashboardPage } from '@/pages/dashboard-page';
import { LoginPage } from '@/pages/login-page';
import { NotificationsPage } from '@/pages/notifications-page';
import { ScanDetailPage } from '@/pages/scan-detail-page';
import { ScansPage } from '@/pages/scans-page';
import { ServersPage } from '@/pages/servers-page';
import { SettingsPage } from '@/pages/settings-page';
import { SetupPage } from '@/pages/setup-page';
import { TargetsPage } from '@/pages/targets-page';
import { VulnerabilitiesPage } from '@/pages/vulnerabilities-page';

export function App() {
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const authQuery = useQuery({
    queryKey: ['auth-status'],
    queryFn: api.auth.status,
    retry: false,
  });

  const authenticated = Boolean(authQuery.data?.authenticated);
  const demoMode = Boolean(authQuery.data?.demoMode);
  const sseConnected = useLiveEvents(authenticated && !demoMode);

  const logoutMutation = useMutation({
    mutationFn: api.auth.logout,
    onSuccess: () => {
      queryClient.clear();
      queryClient.invalidateQueries({ queryKey: ['auth-status'] });
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Sign out failed',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  if (authQuery.isLoading || !authQuery.data) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-3 bg-[#09090b]">
        <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-[#222226] bg-[#141417]">
          <BrandLogoMark className="h-7 w-7" />
        </div>
        <div className="flex items-center gap-2 text-xs text-zinc-400">
          <Spinner className="h-3.5 w-3.5 text-[#05d7a0]" />
          <span>Starting ShieldDeck...</span>
        </div>
      </div>
    );
  }

  const status = authQuery.data;

  if (status?.needsSetup) {
    return (
      <Routes>
        <Route path="/setup" element={<SetupPage />} />
        <Route path="*" element={<Navigate to="/setup" replace />} />
      </Routes>
    );
  }

  if (!status?.authenticated || !status.user) {
    return (
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="*" element={<Navigate to="/login" replace />} />
      </Routes>
    );
  }

  return (
    <Routes>
      <Route
        element={
          <AppShell
            username={status.user.username}
            demoMode={Boolean(status.demoMode)}
            sseConnected={sseConnected}
            onLogout={() => logoutMutation.mutate()}
          />
        }
      >
        <Route path="/" element={<DashboardPage />} />
        <Route path="/servers" element={<ServersPage />} />
        <Route path="/targets" element={<TargetsPage />} />
        <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
        <Route path="/scans" element={<ScansPage />} />
        <Route path="/scans/:id" element={<ScanDetailPage />} />
        <Route path="/analytics" element={<AnalyticsPage />} />
        <Route path="/notifications" element={<NotificationsPage />} />
        <Route path="/settings" element={<SettingsPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
