import type {
  AnalyticsResponse,
  AuthStatusResponse,
  DashboardResponse,
  DiscoveryResult,
  DockerUpdateCheckSummary,
  NotificationChannelDto,
  QueueStatusDto,
  RegistryCredentialDto,
  RegistryTestResult,
  ScanDetailDto,
  ScanDto,
  ServerDto,
  SettingsDto,
  SshTestResult,
  TargetDto,
  VersionInfoDto,
  VulnerabilityIgnoreDto,
  VulnerabilityListResponse,
} from '@shielddeck/shared';

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
    ...init,
  });

  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const body = (await response.json()) as { error?: string };
      if (body.error) message = body.error;
    } catch {
      // ignore json parse error
    }
    throw new ApiError(response.status, message);
  }

  return (await response.json()) as T;
}

export const api = {
  auth: {
    status: () => request<AuthStatusResponse>('/api/auth/status'),
    setup: (body: { username: string; password: string; setupToken: string }) =>
      request<AuthStatusResponse>('/api/auth/setup', {
        method: 'POST',
        body: JSON.stringify(body),
      }),
    login: (body: { username: string; password: string }) =>
      request<{ authenticated: boolean; user: { id: number; username: string } }>(
        '/api/auth/login',
        {
          method: 'POST',
          body: JSON.stringify(body),
        },
      ),
    logout: () => request<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }),
    changePassword: (body: { currentPassword: string; newPassword: string }) =>
      request<{ ok: boolean }>('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify(body),
      }),
  },

  dashboard: {
    get: () => request<DashboardResponse>('/api/dashboard'),
  },

  servers: {
    list: () => request<{ servers: ServerDto[] }>('/api/servers'),
    create: (body: {
      name: string;
      host: string;
      port: number;
      username: string;
      authType: 'key' | 'password';
      credential: string;
      passphrase?: string | null;
      scanRoots: string;
      scheduleEnabled: boolean;
      scheduleCron?: string | null;
      hostKeyFingerprint?: string | null;
      hostKeyAlgorithm?: string | null;
    }) =>
      request<{ server: ServerDto }>('/api/servers', {
        method: 'POST',
        body: JSON.stringify(body),
      }),
    update: (
      id: number,
      body: {
        name?: string;
        host?: string;
        port?: number;
        username?: string;
        authType?: 'key' | 'password';
        credential?: string;
        passphrase?: string | null;
        scanRoots?: string;
        scheduleEnabled?: boolean;
        scheduleCron?: string | null;
        hostKeyFingerprint?: string | null;
        hostKeyAlgorithm?: string | null;
      },
    ) =>
      request<{ server: ServerDto }>(`/api/servers/${id}`, {
        method: 'PUT',
        body: JSON.stringify(body),
      }),
    remove: (id: number) =>
      request<{ ok: boolean }>(`/api/servers/${id}`, { method: 'DELETE' }),
    trustHostKey: (
      id: number,
      body?: { fingerprint?: string; algorithm?: string | null },
    ) =>
      request<{ server: ServerDto }>(`/api/servers/${id}/trust-host-key`, {
        method: 'POST',
        body: JSON.stringify(body ?? {}),
      }),
    testRaw: (body: {
      host: string;
      port: number;
      username: string;
      authType: 'key' | 'password';
      credential: string;
      passphrase?: string | null;
    }) =>
      request<SshTestResult>('/api/servers/test-connection', {
        method: 'POST',
        body: JSON.stringify(body),
      }),
    testSaved: (id: number) =>
      request<SshTestResult>(`/api/servers/${id}/test-connection`, {
        method: 'POST',
      }),
    discover: (id: number) =>
      request<DiscoveryResult>(`/api/servers/${id}/discover`, {
        method: 'POST',
      }),
    scan: (id: number) =>
      request<{ scan: ScanDto }>(`/api/servers/${id}/scan`, {
        method: 'POST',
      }),
  },

  targets: {
    list: (serverId?: number) => {
      const qs = serverId ? `?serverId=${serverId}` : '';
      return request<{ targets: TargetDto[] }>(`/api/targets${qs}`);
    },
    create: (body: {
      serverId: number;
      type: 'docker' | 'nodejs';
      name?: string;
      identifier: string;
      lockfile?: 'package-lock.json' | 'pnpm-lock.yaml' | 'yarn.lock';
      pinned?: boolean;
    }) =>
      request<{ target: TargetDto }>('/api/targets', {
        method: 'POST',
        body: JSON.stringify(body),
      }),
    togglePin: (id: number, pinned?: boolean) =>
      request<{ target: TargetDto }>(`/api/targets/${id}/toggle-pin`, {
        method: 'PATCH',
        body: JSON.stringify(pinned === undefined ? {} : { pinned }),
      }),
    scan: (id: number) =>
      request<{ scan: ScanDto }>(`/api/targets/${id}/scan`, {
        method: 'POST',
      }),
    checkUpdates: (serverId?: number) =>
      request<{ summary: DockerUpdateCheckSummary; targets: TargetDto[] }>(
        '/api/targets/check-updates',
        {
          method: 'POST',
          body: JSON.stringify(serverId ? { serverId } : {}),
        },
      ),
    remove: (id: number) =>
      request<{ ok: boolean }>(`/api/targets/${id}`, { method: 'DELETE' }),
  },

  scans: {
    list: (limit = 50, serverId?: number) => {
      const params = new URLSearchParams({ limit: String(limit) });
      if (serverId) params.set('serverId', String(serverId));
      return request<{ scans: ScanDto[]; queue: QueueStatusDto }>(
        `/api/scans?${params.toString()}`,
      );
    },
    get: (id: number) => request<{ scan: ScanDetailDto }>(`/api/scans/${id}`),
    scanAll: () =>
      request<{ scans: ScanDto[]; queuedCount: number; queue: QueueStatusDto }>(
        '/api/scans/scan-all',
        { method: 'POST' },
      ),
    cancel: (id: number) =>
      request<{ scan: ScanDto }>(`/api/scans/${id}/cancel`, { method: 'POST' }),
    remove: (id: number) =>
      request<{ ok: boolean }>(`/api/scans/${id}`, { method: 'DELETE' }),
    queueStatus: () => request<QueueStatusDto>('/api/scans/queue-status'),
  },

  vulnerabilities: {
    list: (params: {
      search?: string;
      serverId?: number | null;
      targetId?: number | null;
      layer?: string;
      severity?: string;
      fixableOnly?: boolean;
      kevOnly?: boolean;
      ignoredOnly?: boolean;
      status?: 'open' | 'fixed' | 'all';
      sortBy?: string;
      page?: number;
      pageSize?: number;
    }) => {
      const qs = new URLSearchParams();
      if (params.search) qs.set('search', params.search);
      if (params.serverId) qs.set('serverId', String(params.serverId));
      if (params.targetId) qs.set('targetId', String(params.targetId));
      if (params.layer && params.layer !== 'all') qs.set('layer', params.layer);
      if (params.severity && params.severity !== 'all') qs.set('severity', params.severity);
      qs.set('fixableOnly', params.fixableOnly === false ? 'false' : 'true');
      if (params.kevOnly) qs.set('kevOnly', 'true');
      if (params.ignoredOnly) qs.set('ignoredOnly', 'true');
      if (params.status) qs.set('status', params.status);
      if (params.sortBy) qs.set('sortBy', params.sortBy);
      if (params.page) qs.set('page', String(params.page));
      if (params.pageSize) qs.set('pageSize', String(params.pageSize));
      return request<VulnerabilityListResponse>(
        `/api/vulnerabilities?${qs.toString()}`,
      );
    },
    ignores: () =>
      request<{ ignores: VulnerabilityIgnoreDto[] }>('/api/vulnerabilities/ignores'),
    ignore: (body: {
      cveId: string;
      pkgName?: string | null;
      serverId?: number | null;
      targetId?: number | null;
      status: 'ignored' | 'acknowledged';
      reason: string;
    }) =>
      request<{ ignore: VulnerabilityIgnoreDto }>('/api/vulnerabilities/ignore', {
        method: 'POST',
        body: JSON.stringify(body),
      }),
    removeIgnore: (id: number) =>
      request<{ ok: boolean }>(`/api/vulnerabilities/ignore/${id}`, {
        method: 'DELETE',
      }),
  },

  analytics: {
    get: (days = 30) => request<AnalyticsResponse>(`/api/analytics?days=${days}`),
  },

  notifications: {
    list: () => request<{ channels: NotificationChannelDto[] }>('/api/notifications'),
    create: (body: {
      name: string;
      type: 'discord' | 'telegram' | 'webhook';
      enabled: boolean;
      minSeverity: 'CRITICAL' | 'HIGH';
      fixableOnly: boolean;
      newOnly: boolean;
      webhookUrl?: string;
      botToken?: string;
      chatId?: string;
      secretHeader?: string;
    }) =>
      request<{ channel: NotificationChannelDto }>('/api/notifications', {
        method: 'POST',
        body: JSON.stringify(body),
      }),
    update: (
      id: number,
      body: {
        name?: string;
        type?: 'discord' | 'telegram' | 'webhook';
        enabled?: boolean;
        minSeverity?: 'CRITICAL' | 'HIGH';
        fixableOnly?: boolean;
        newOnly?: boolean;
        webhookUrl?: string;
        botToken?: string;
        chatId?: string;
        secretHeader?: string;
      },
    ) =>
      request<{ channel: NotificationChannelDto }>(`/api/notifications/${id}`, {
        method: 'PATCH',
        body: JSON.stringify(body),
      }),
    remove: (id: number) =>
      request<{ ok: boolean }>(`/api/notifications/${id}`, { method: 'DELETE' }),
    test: (id: number) =>
      request<{ ok: boolean; message: string }>(`/api/notifications/${id}/test`, {
        method: 'POST',
      }),
  },

  registries: {
    list: () => request<{ registries: RegistryCredentialDto[] }>('/api/registries'),
    create: (body: {
      name: string;
      registry: string;
      username: string;
      secret: string;
    }) =>
      request<{ registry: RegistryCredentialDto }>('/api/registries', {
        method: 'POST',
        body: JSON.stringify(body),
      }),
    update: (
      id: number,
      body: {
        name?: string;
        registry?: string;
        username?: string;
        secret?: string;
      },
    ) =>
      request<{ registry: RegistryCredentialDto }>(`/api/registries/${id}`, {
        method: 'PATCH',
        body: JSON.stringify(body),
      }),
    remove: (id: number) =>
      request<{ ok: boolean }>(`/api/registries/${id}`, { method: 'DELETE' }),
    test: (body: {
      id?: number;
      registry: string;
      username: string;
      secret?: string;
    }) =>
      request<RegistryTestResult>('/api/registries/test', {
        method: 'POST',
        body: JSON.stringify(body),
      }),
    testSaved: (id: number) =>
      request<RegistryTestResult>(`/api/registries/${id}/test`, {
        method: 'POST',
      }),
  },

  settings: {
    get: () => request<SettingsDto>('/api/settings'),
    update: (body: {
      globalScheduleEnabled?: boolean;
      globalScheduleCron?: string;
      ignoreUnfixedCves?: boolean;
      retentionDays?: number;
    }) =>
      request<SettingsDto>('/api/settings', {
        method: 'PUT',
        body: JSON.stringify(body),
      }),
    refreshTrivyDb: () =>
      request<{ ok: boolean; settings: SettingsDto }>(
        '/api/settings/refresh-trivy-db',
        { method: 'POST' },
      ),
  },

  system: {
    version: (refresh = false) =>
      request<VersionInfoDto>(
        `/api/system/version${refresh ? '?refresh=true' : ''}`,
      ),
  },
};
