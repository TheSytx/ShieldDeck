import type {
  ScanStatus,
  ServerConnectionStatus,
  SeverityLevel,
  TargetScanStatus,
} from '@shielddeck/shared';
import { cn } from '@/lib/utils';

type BadgeKind = SeverityLevel | 'CLEAN' | 'FIXED';

const SEVERITY_STYLES: Record<
  BadgeKind,
  { label: string; dot: string; pill: string }
> = {
  CRITICAL: {
    label: 'Critical',
    dot: 'bg-[#ef4444] shadow-[0_0_8px_#ef4444]',
    pill: 'border-red-500/30 bg-red-500/10 text-red-400',
  },
  HIGH: {
    label: 'High',
    dot: 'bg-[#f97316] shadow-[0_0_8px_#f97316]',
    pill: 'border-orange-500/30 bg-orange-500/10 text-orange-400',
  },
  MEDIUM: {
    label: 'Medium',
    dot: 'bg-[#f59e0b] shadow-[0_0_8px_#f59e0b]',
    pill: 'border-amber-500/30 bg-amber-500/10 text-amber-400',
  },
  LOW: {
    label: 'Low',
    dot: 'bg-[#71717a]',
    pill: 'border-zinc-700 bg-zinc-800/70 text-zinc-400',
  },
  UNKNOWN: {
    label: 'Unknown',
    dot: 'bg-[#71717a]',
    pill: 'border-zinc-700 bg-zinc-800/70 text-zinc-400',
  },
  CLEAN: {
    label: 'Clean',
    dot: 'bg-[#10b981] shadow-[0_0_8px_#10b981]',
    pill: 'border-emerald-500/30 bg-emerald-500/10 text-[#05d7a0]',
  },
  FIXED: {
    label: 'Fixed',
    dot: 'bg-[#10b981] shadow-[0_0_8px_#10b981]',
    pill: 'border-emerald-500/30 bg-emerald-500/10 text-[#05d7a0]',
  },
};

export function SeverityBadge({
  severity,
  count,
  className,
}: {
  severity: BadgeKind;
  count?: number;
  className?: string;
}) {
  const style = SEVERITY_STYLES[severity] ?? SEVERITY_STYLES.UNKNOWN;
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium leading-none',
        style.pill,
        className,
      )}
    >
      <span className={cn('h-1.5 w-1.5 rounded-full shrink-0', style.dot)} />
      <span>{style.label}</span>
      {count !== undefined && (
        <span className="font-mono text-[10px] opacity-90">{count}</span>
      )}
    </span>
  );
}

const SCAN_STATUS_STYLES: Record<
  ScanStatus,
  { label: string; dot: string; pill: string }
> = {
  queued: {
    label: 'Queued',
    dot: 'bg-zinc-400',
    pill: 'border-zinc-700 bg-zinc-800/70 text-zinc-300',
  },
  running: {
    label: 'Running',
    dot: 'bg-[#05d7a0] animate-pulse shadow-[0_0_8px_#05d7a0]',
    pill: 'border-emerald-500/35 bg-emerald-500/10 text-[#05d7a0]',
  },
  completed: {
    label: 'Completed',
    dot: 'bg-[#10b981] shadow-[0_0_8px_#10b981]',
    pill: 'border-emerald-500/30 bg-emerald-500/10 text-[#05d7a0]',
  },
  completed_with_warnings: {
    label: 'Warnings',
    dot: 'bg-[#f59e0b] shadow-[0_0_8px_#f59e0b]',
    pill: 'border-amber-500/30 bg-amber-500/10 text-amber-400',
  },
  failed: {
    label: 'Failed',
    dot: 'bg-[#ef4444] shadow-[0_0_8px_#ef4444]',
    pill: 'border-red-500/30 bg-red-500/10 text-red-400',
  },
  cancelled: {
    label: 'Cancelled',
    dot: 'bg-zinc-500',
    pill: 'border-zinc-700 bg-zinc-900 text-zinc-400',
  },
};

export function ScanStatusBadge({
  status,
  className,
}: {
  status: ScanStatus;
  className?: string;
}) {
  const style = SCAN_STATUS_STYLES[status] ?? SCAN_STATUS_STYLES.queued;
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium leading-none',
        style.pill,
        className,
      )}
    >
      <span className={cn('h-1.5 w-1.5 rounded-full shrink-0', style.dot)} />
      <span>{style.label}</span>
    </span>
  );
}

export function ConnectionStatusBadge({
  status,
}: {
  status: ServerConnectionStatus;
}) {
  if (status === 'online') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-[#05d7a0]">
        <span className="h-1.5 w-1.5 rounded-full bg-[#10b981] shadow-[0_0_8px_#10b981]" />
        Online
      </span>
    );
  }
  if (status === 'offline') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-red-500/30 bg-red-500/10 px-2 py-0.5 text-[11px] font-medium text-red-400">
        <span className="h-1.5 w-1.5 rounded-full bg-[#ef4444] shadow-[0_0_8px_#ef4444]" />
        Offline
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-zinc-700 bg-zinc-800/70 px-2 py-0.5 text-[11px] font-medium text-zinc-400">
      <span className="h-1.5 w-1.5 rounded-full bg-zinc-500" />
      Untested
    </span>
  );
}

export function NotScannedBadge({ className }: { className?: string }) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-full border border-[#27272a] bg-[#18181b] px-2 py-0.5 text-[11px] font-medium leading-none text-[#a1a1aa]',
        className,
      )}
    >
      <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[#71717a]" />
      <span>Not scanned</span>
    </span>
  );
}

export function TargetStatusBadge({
  status,
}: {
  status: TargetScanStatus | null;
}) {
  if (!status) {
    return <NotScannedBadge />;
  }
  if (status === 'clean') return <SeverityBadge severity="CLEAN" />;
  if (status === 'vulnerable') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-orange-500/30 bg-orange-500/10 px-2 py-0.5 text-[11px] font-medium text-orange-400">
        <span className="h-1.5 w-1.5 rounded-full bg-[#f97316]" />
        Vulnerable
      </span>
    );
  }
  if (status === 'warning') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-400">
        <span className="h-1.5 w-1.5 rounded-full bg-[#f59e0b]" />
        Warning
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-red-500/30 bg-red-500/10 px-2 py-0.5 text-[11px] font-medium text-red-400">
      <span className="h-1.5 w-1.5 rounded-full bg-[#ef4444]" />
      Failed
    </span>
  );
}
