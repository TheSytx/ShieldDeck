import { Box, Cpu, FileCode2 } from 'lucide-react';
import type { TargetLayer } from '@shielddeck/shared';
import { cn } from '@/lib/utils';

const LAYER_META: Record<
  TargetLayer,
  { label: string; icon: typeof Cpu; className: string }
> = {
  os: {
    label: 'OS',
    icon: Cpu,
    className: 'border-zinc-700 bg-zinc-800/80 text-zinc-200',
  },
  docker: {
    label: 'Docker',
    icon: Box,
    className: 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300',
  },
  nodejs: {
    label: 'Node.js',
    icon: FileCode2,
    className: 'border-emerald-500/30 bg-emerald-500/10 text-[#05d7a0]',
  },
};

export function LayerBadge({
  layer,
  className,
}: {
  layer: TargetLayer;
  className?: string;
}) {
  const meta = LAYER_META[layer] ?? LAYER_META.os;
  const Icon = meta.icon;
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium leading-none',
        meta.className,
        className,
      )}
    >
      <Icon className="h-3 w-3 shrink-0" />
      <span>{meta.label}</span>
    </span>
  );
}
