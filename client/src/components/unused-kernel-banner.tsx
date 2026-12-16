import * as React from 'react';
import { Check, Copy, Wrench, X } from 'lucide-react';
import { useToast } from '@/components/ui/toast';
import { InfoTooltip } from '@/components/ui/tooltip';
import { cn } from '@/lib/utils';

const CLEANUP_COMMAND = 'sudo apt autoremove --purge -y';
const STORAGE_KEY = 'shielddeck:dismissed-kernel-banners';

function readDismissedSet(): Set<string> {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return new Set();
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? new Set(parsed.filter((v): v is string => typeof v === 'string'))
      : new Set();
  } catch {
    return new Set();
  }
}

function saveDismissedFingerprint(fingerprint: string): void {
  try {
    const set = readDismissedSet();
    set.add(fingerprint);
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(Array.from(set)));
  } catch {
    // ignore storage errors
  }
}

interface UnusedKernelBannerProps {
  kernels: string[];
  serverLabel?: string;
  dismissKey?: string;
  className?: string;
}

export function UnusedKernelBanner({
  kernels,
  serverLabel,
  dismissKey,
  className,
}: UnusedKernelBannerProps) {
  const { toast } = useToast();
  const [copied, setCopied] = React.useState(false);

  const fingerprint = React.useMemo(() => {
    const sorted = [...kernels].sort().join(',');
    return dismissKey ? `${dismissKey}::${sorted}` : `${serverLabel ?? 'host'}::${sorted}`;
  }, [dismissKey, serverLabel, kernels]);

  const [dismissed, setDismissed] = React.useState(() =>
    readDismissedSet().has(fingerprint),
  );

  React.useEffect(() => {
    setDismissed(readDismissedSet().has(fingerprint));
  }, [fingerprint]);

  if (kernels.length === 0 || dismissed) return null;

  const preview =
    kernels.length <= 2
      ? kernels.join(', ')
      : `${kernels.slice(0, 2).join(', ')} +${kernels.length - 2} more`;

  const handleCopy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(CLEANUP_COMMAND);
      setCopied(true);
      toast({
        variant: 'success',
        title: 'Cleanup command copied',
        description: CLEANUP_COMMAND,
      });
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleDismiss = (e: React.MouseEvent) => {
    e.stopPropagation();
    saveDismissedFingerprint(fingerprint);
    setDismissed(true);
  };

  return (
    <div
      className={cn(
        'flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-200',
        className,
      )}
    >
      <div className="flex min-w-0 flex-1 items-center gap-2">
        <Wrench className="h-3.5 w-3.5 shrink-0 text-amber-400" />
        <p className="min-w-0 leading-relaxed text-amber-100/90">
          {serverLabel && (
            <span className="mr-1 font-semibold text-amber-200">
              {serverLabel}:
            </span>
          )}
          <span className="font-medium text-amber-200">
            {kernels.length} unused old{' '}
            {kernels.length === 1 ? 'kernel' : 'kernels'} detected on disk
          </span>{' '}
          (
          <code className="font-mono text-[10.5px] text-amber-300">
            {preview}
          </code>
          ) — excluded from active findings. Clean up with:{' '}
          <code className="rounded border border-amber-500/30 bg-[#09090b] px-1.5 py-0.5 font-mono text-[10.5px] text-[#05d7a0]">
            {CLEANUP_COMMAND}
          </code>
        </p>
      </div>

      <div className="flex shrink-0 items-center gap-1.5">
        <InfoTooltip content="Copy cleanup command">
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex h-6 shrink-0 cursor-pointer items-center gap-1 rounded border border-amber-500/35 bg-[#09090b] px-2 text-[10.5px] font-medium text-amber-200 transition-colors hover:border-amber-400/60 hover:bg-[#18181b] hover:text-zinc-100"
          >
            {copied ? (
              <>
                <Check className="h-3 w-3 text-[#05d7a0]" />
                Copied
              </>
            ) : (
              <>
                <Copy className="h-3 w-3" />
                Copy
              </>
            )}
          </button>
        </InfoTooltip>

        <InfoTooltip content="Dismiss warning">
          <button
            type="button"
            onClick={handleDismiss}
            aria-label="Dismiss old kernel warning"
            className="inline-flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded border border-amber-500/35 bg-[#09090b] text-amber-300/80 transition-colors hover:border-amber-400/60 hover:bg-[#18181b] hover:text-zinc-100"
          >
            <X className="h-3 w-3" />
          </button>
        </InfoTooltip>
      </div>
    </div>
  );
}
