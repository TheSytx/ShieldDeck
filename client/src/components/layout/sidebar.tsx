import { Link, NavLink } from 'react-router-dom';
import {
  Activity,
  BarChart3,
  Bell,
  Crosshair,
  LayoutDashboard,
  LogOut,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  Server,
  Settings,
  ShieldAlert,
} from 'lucide-react';
import type { VersionInfoDto } from '@shielddeck/shared';
import { BrandLogoMark } from '@/components/brand-logo';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import { cn } from '@/lib/utils';

interface SidebarProps {
  collapsed: boolean;
  onToggleCollapse: () => void;
  onOpenCommandPalette: () => void;
  username: string;
  demoMode?: boolean;
  sseConnected: boolean;
  onLogout: () => void;
  versionInfo?: VersionInfoDto;
  activeScanCount: number;
}

const WORKSPACE_ITEMS = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/servers', label: 'Servers', icon: Server },
  { to: '/targets', label: 'Targets', icon: Crosshair },
  { to: '/vulnerabilities', label: 'Vulnerabilities', icon: ShieldAlert },
  { to: '/scans', label: 'Scans', icon: Activity },
  { to: '/analytics', label: 'Analytics', icon: BarChart3 },
];

const MANAGE_ITEMS = [
  { to: '/notifications', label: 'Notifications', icon: Bell },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export function Sidebar({
  collapsed,
  onToggleCollapse,
  onOpenCommandPalette,
  username,
  demoMode = false,
  sseConnected,
  onLogout,
  versionInfo,
  activeScanCount,
}: SidebarProps) {
  const displayVersion = versionInfo?.currentVersion
    ? `v${versionInfo.currentVersion}`
    : 'v1.2.0';
  const hasUpdate = Boolean(
    versionInfo?.updateAvailable && versionInfo.latestVersion,
  );

  return (
    <TooltipProvider delayDuration={150}>
      <aside
        className={cn(
          'flex h-screen shrink-0 flex-col border-r border-[#222226] bg-[#0b0b0d] transition-all duration-200',
          collapsed ? 'w-[60px]' : 'w-[244px]',
        )}
      >
        {/* Brand header (ActionDeck style with version badge) */}
        <div className="flex h-14 items-center gap-2.5 border-b border-[#222226] px-3.5">
          <Link
            to="/"
            className="relative flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-[#222226] bg-[#111113] transition-colors hover:border-[#2e2e34]"
            title="ShieldDeck"
          >
            <BrandLogoMark className="h-5 w-5" />
            {collapsed && hasUpdate && (
              <span
                className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full bg-[#05d7a0] shadow-[0_0_6px_#05d7a0]"
                aria-label="Update available"
              />
            )}
          </Link>

          {!collapsed && (
            <div className="flex min-w-0 items-center gap-2">
              <Link
                to="/"
                className="text-sm font-bold tracking-tight text-white"
              >
                ShieldDeck
              </Link>
              {hasUpdate ? (
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Link
                      to="/settings"
                      className="inline-flex items-center gap-1.5 rounded px-1 py-0.5 font-mono text-[11px] text-zinc-400 transition-colors hover:bg-[#18181b] hover:text-zinc-200"
                    >
                      <span>{displayVersion}</span>
                      <span className="relative flex h-1.5 w-1.5">
                        <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-[#05d7a0] opacity-75" />
                        <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-[#05d7a0] shadow-[0_0_6px_#05d7a0]" />
                      </span>
                    </Link>
                  </TooltipTrigger>
                  <TooltipContent side="right">
                    Update available:{' '}
                    <span className="font-mono text-[#05d7a0]">
                      v{versionInfo?.latestVersion}
                    </span>{' '}
                    — open Settings for details
                  </TooltipContent>
                </Tooltip>
              ) : (
                <span className="font-mono text-[11px] text-zinc-500">
                  {displayVersion}
                </span>
              )}
            </div>
          )}
        </div>

        {/* Ctrl+K Search trigger */}
        <div className="p-2.5">
          <button
            type="button"
            onClick={onOpenCommandPalette}
            className={cn(
              'flex w-full items-center rounded-md border border-[#222226] bg-[#111113] text-xs text-zinc-400 transition-colors hover:border-[#2e2e34] hover:text-zinc-200 focus-emerald',
              collapsed ? 'h-9 justify-center px-0' : 'h-8 justify-between px-2.5',
            )}
            title="Search (Ctrl+K)"
          >
            <span className="flex items-center gap-2">
              <Search className="h-3.5 w-3.5 text-zinc-500" />
              {!collapsed && <span>Search</span>}
            </span>
            {!collapsed && (
              <kbd className="rounded border border-[#26262c] bg-[#18181b] px-1.5 py-0.5 font-mono text-[10px] text-zinc-400">
                Ctrl+K
              </kbd>
            )}
          </button>
        </div>

        {/* Navigation groups */}
        <nav className="flex-1 space-y-5 overflow-y-auto px-2 py-1">
          <div>
            {!collapsed && (
              <p className="px-2.5 pb-1.5 text-[11px] font-medium text-zinc-500">
                Workspace
              </p>
            )}
            <div className="space-y-0.5">
              {WORKSPACE_ITEMS.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.end}
                    title={collapsed ? item.label : undefined}
                    className={({ isActive }) =>
                      cn(
                        'flex items-center gap-2.5 rounded-md border px-2.5 py-1.5 text-[13px] font-medium transition-colors',
                        collapsed && 'justify-center px-0',
                        isActive
                          ? 'border-[#26262b] bg-[#18181b] text-white'
                          : 'border-transparent text-zinc-400 hover:bg-[#141417] hover:text-zinc-100',
                      )
                    }
                  >
                    {({ isActive }) => (
                      <>
                        <Icon
                          className={cn(
                            'h-4 w-4 shrink-0',
                            isActive ? 'text-[#05d7a0]' : 'text-zinc-500',
                          )}
                        />
                        {!collapsed && (
                          <span className="flex-1 truncate">{item.label}</span>
                        )}
                        {!collapsed &&
                          item.to === '/scans' &&
                          activeScanCount > 0 && (
                            <span className="inline-flex h-4 min-w-[18px] items-center justify-center rounded-full bg-[#10b981]/20 px-1.5 font-mono text-[10px] font-semibold text-[#05d7a0]">
                              {activeScanCount}
                            </span>
                          )}
                      </>
                    )}
                  </NavLink>
                );
              })}
            </div>
          </div>

          <div>
            {!collapsed && (
              <p className="px-2.5 pb-1.5 text-[11px] font-medium text-zinc-500">
                Manage
              </p>
            )}
            <div className="space-y-0.5">
              {MANAGE_ITEMS.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    title={collapsed ? item.label : undefined}
                    className={({ isActive }) =>
                      cn(
                        'flex items-center gap-2.5 rounded-md border px-2.5 py-1.5 text-[13px] font-medium transition-colors',
                        collapsed && 'justify-center px-0',
                        isActive
                          ? 'border-[#26262b] bg-[#18181b] text-white'
                          : 'border-transparent text-zinc-400 hover:bg-[#141417] hover:text-zinc-100',
                      )
                    }
                  >
                    {({ isActive }) => (
                      <>
                        <Icon
                          className={cn(
                            'h-4 w-4 shrink-0',
                            isActive ? 'text-[#05d7a0]' : 'text-zinc-500',
                          )}
                        />
                        {!collapsed && (
                          <span className="truncate">{item.label}</span>
                        )}
                      </>
                    )}
                  </NavLink>
                );
              })}
            </div>
          </div>
        </nav>

        {/* Live SSE indicator + ActionDeck-style User & Collapse footer */}
        <div className="space-y-2 border-t border-[#222226] p-2.5">
          {!collapsed && (
            <div className="flex items-center justify-between rounded-md border border-[#222226] bg-[#111113] px-2 py-1">
              <span className="flex items-center gap-2 text-[11px] text-zinc-400">
                <span
                  className={cn(
                    'h-1.5 w-1.5 rounded-full',
                    demoMode
                      ? 'bg-amber-400 shadow-[0_0_6px_#f59e0b]'
                      : sseConnected
                        ? 'bg-[#10b981] shadow-[0_0_6px_#10b981]'
                        : 'bg-zinc-600',
                  )}
                />
                {demoMode
                  ? 'Read-only demo'
                  : sseConnected
                    ? 'Live stream active'
                    : 'Reconnecting...'}
              </span>
            </div>
          )}

          <div
            className={cn(
              'flex items-center gap-2',
              collapsed ? 'flex-col' : 'justify-between',
            )}
          >
            <div className="flex min-w-0 items-center gap-2">
              <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full border border-[#27272d] bg-[#18181b] text-xs font-semibold uppercase text-zinc-200">
                {username.slice(0, 1)}
              </div>
              {!collapsed && (
                <div className="min-w-0">
                  <p className="truncate text-xs font-medium text-zinc-200">
                    {username}
                  </p>
                  <p className="text-[10px] text-zinc-500">
                    {demoMode ? 'Read-only Demo' : 'Administrator'}
                  </p>
                </div>
              )}
            </div>

            <div
              className={cn(
                'flex items-center gap-1',
                collapsed && 'flex-col',
              )}
            >
              <button
                type="button"
                onClick={onLogout}
                title="Sign out"
                className="flex h-7 w-7 items-center justify-center rounded-md text-zinc-500 transition-colors hover:bg-[#18181b] hover:text-zinc-200"
              >
                <LogOut className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={onToggleCollapse}
                title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
                className="flex h-7 w-7 items-center justify-center rounded-md text-zinc-500 transition-colors hover:bg-[#18181b] hover:text-zinc-200"
              >
                {collapsed ? (
                  <PanelLeftOpen className="h-3.5 w-3.5" />
                ) : (
                  <PanelLeftClose className="h-3.5 w-3.5" />
                )}
              </button>
            </div>
          </div>
        </div>
      </aside>
    </TooltipProvider>
  );
}
