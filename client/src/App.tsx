import { Navigate, Route, Routes } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AppShell } from '@/components/layout/app-shell';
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

  const authQuery = useQuery({
    queryKey: ['auth-status'],
    queryFn: api.auth.status,
    retry: false,
  });

  const authenticated = Boolean(authQuery.data?.authenticated);
  const sseConnected = useLiveEvents(authenticated);

  const logoutMutation = useMutation({
    mutationFn: api.auth.logout,
    onSuccess: () => {
      queryClient.clear();
      queryClient.invalidateQueries({ queryKey: ['auth-status'] });
    },
  });

  if (authQuery.isLoading) {
    return (
      <div className="flex h-screen items-center justify-center bg-[#09090b] text-xs text-zinc-400">
        Loading ShieldDeck...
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
