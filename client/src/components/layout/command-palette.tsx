import * as React from 'react';
import { useNavigate } from 'react-router-dom';
import { Command } from 'cmdk';
import {
  Activity,
  BarChart3,
  Bell,
  Crosshair,
  LayoutDashboard,
  Plus,
  Radar,
  Search,
  Server,
  Settings,
  ShieldAlert,
} from 'lucide-react';

interface CommandPaletteProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onAddServer: () => void;
  onScanAll: () => void;
}

export function CommandPalette({
  open,
  onOpenChange,
  onAddServer,
  onScanAll,
}: CommandPaletteProps) {
  const navigate = useNavigate();

  React.useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        onOpenChange(!open);
      } else if (e.key === 'Escape' && open) {
        onOpenChange(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onOpenChange]);

  if (!open) return null;

  const go = (path: string) => {
    navigate(path);
    onOpenChange(false);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/75 pt-[16vh] px-4"
      onClick={() => onOpenChange(false)}
    >
      <div
        className="w-full max-w-lg overflow-hidden rounded-lg border border-[#222226] bg-[#111113] shadow-2xl shadow-black/90"
        onClick={(e) => e.stopPropagation()}
      >
        <Command label="ShieldDeck Command Palette" className="w-full">
          <div className="flex items-center border-b border-[#222226] px-3">
            <Search className="mr-2.5 h-4 w-4 shrink-0 text-zinc-500" />
            <Command.Input
              autoFocus
              placeholder="Jump to page or run security action..."
              className="h-11 w-full bg-transparent text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none"
            />
          </div>

          <Command.List className="max-h-80 overflow-y-auto p-2">
            <Command.Empty className="py-8 text-center text-xs text-zinc-500">
              No matching command found.
            </Command.Empty>

            <Command.Group
              heading="Quick Actions"
              className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-[10px] [&_[cmdk-group-heading]]:font-semibold [&_[cmdk-group-heading]]:uppercase [&_[cmdk-group-heading]]:tracking-wider [&_[cmdk-group-heading]]:text-zinc-500"
            >
              <Command.Item
                onSelect={() => {
                  onOpenChange(false);
                  onScanAll();
                }}
                className="flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-xs text-zinc-200 aria-selected:bg-[#18181b] aria-selected:text-[#05d7a0]"
              >
                <Radar className="h-4 w-4 text-[#05d7a0]" />
                <span>Scan All Servers</span>
              </Command.Item>
              <Command.Item
                onSelect={() => {
                  onOpenChange(false);
                  onAddServer();
                }}
                className="flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-xs text-zinc-200 aria-selected:bg-[#18181b] aria-selected:text-[#05d7a0]"
              >
                <Plus className="h-4 w-4 text-[#05d7a0]" />
                <span>Add Server</span>
              </Command.Item>
            </Command.Group>

            <Command.Group
              heading="Navigation"
              className="mt-2 [&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-[10px] [&_[cmdk-group-heading]]:font-semibold [&_[cmdk-group-heading]]:uppercase [&_[cmdk-group-heading]]:tracking-wider [&_[cmdk-group-heading]]:text-zinc-500"
            >
              {[
                { label: 'Dashboard', to: '/', icon: LayoutDashboard },
                { label: 'Servers', to: '/servers', icon: Server },
                { label: 'Targets', to: '/targets', icon: Crosshair },
                { label: 'Vulnerabilities', to: '/vulnerabilities', icon: ShieldAlert },
                { label: 'Scans', to: '/scans', icon: Activity },
                { label: 'Analytics', to: '/analytics', icon: BarChart3 },
                { label: 'Notifications', to: '/notifications', icon: Bell },
                { label: 'Settings', to: '/settings', icon: Settings },
              ].map((item) => {
                const Icon = item.icon;
                return (
                  <Command.Item
                    key={item.to}
                    onSelect={() => go(item.to)}
                    className="flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-xs text-zinc-300 aria-selected:bg-[#18181b] aria-selected:text-zinc-50"
                  >
                    <Icon className="h-4 w-4 text-zinc-500" />
                    <span>{item.label}</span>
                  </Command.Item>
                );
              })}
            </Command.Group>
          </Command.List>
        </Command>
      </div>
    </div>
  );
}
