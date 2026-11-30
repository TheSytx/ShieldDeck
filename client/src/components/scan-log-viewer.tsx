import * as React from 'react';
import { Check, Copy, Terminal } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

interface ScanLogViewerProps {
  lines: string[];
  isLive?: boolean;
  className?: string;
}

function getLineColor(line: string): string {
  if (line.includes('[fatal]') || line.includes('[error]')) return 'text-red-400';
  if (line.includes('[warn]')) return 'text-amber-400';
  if (line.includes('[done]') || line.includes('updated successfully')) {
    return 'text-[#05d7a0]';
  }
  if (line.includes('[ssh]') || line.includes('[trivy]')) return 'text-zinc-200';
  return 'text-zinc-400';
}

export function ScanLogViewer({
  lines,
  isLive = false,
  className,
}: ScanLogViewerProps) {
  const scrollRef = React.useRef<HTMLDivElement>(null);
  const [copied, setCopied] = React.useState(false);

  React.useEffect(() => {
    const el = scrollRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [lines.length]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(lines.join('\n'));
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore clipboard failures
    }
  };

  return (
    <div
      className={cn(
        'flex flex-col overflow-hidden rounded-lg border border-[#222226] bg-[#09090b]',
        className,
      )}
    >
      <div className="flex items-center justify-between border-b border-[#222226] bg-[#111113] px-3.5 py-2">
        <div className="flex items-center gap-2 text-xs font-medium text-zinc-300">
          <Terminal className="h-3.5 w-3.5 text-[#05d7a0]" />
          <span>Scanner Console</span>
          {isLive && (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-medium text-[#05d7a0]">
              <span className="h-1.5 w-1.5 rounded-full bg-[#05d7a0] animate-pulse" />
              Live SSE
            </span>
          )}
        </div>
        <Button
          variant="ghost"
          size="sm"
          className="h-7 px-2 text-[11px]"
          onClick={handleCopy}
          disabled={lines.length === 0}
        >
          {copied ? (
            <>
              <Check className="h-3 w-3 text-[#05d7a0]" />
              Copied
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" />
              Copy Logs
            </>
          )}
        </Button>
      </div>

      <div
        ref={scrollRef}
        className="max-h-[460px] min-h-[260px] overflow-y-auto p-3.5 font-mono text-xs leading-relaxed"
      >
        {lines.length === 0 ? (
          <div className="py-10 text-center text-zinc-500">
            Waiting for scanner output...
          </div>
        ) : (
          lines.map((line, index) => (
            <div key={index} className="flex gap-3 hover:bg-[#18181b]/70 px-1 rounded">
              <span className="w-8 shrink-0 select-none text-right text-zinc-600">
                {index + 1}
              </span>
              <span className={cn('whitespace-pre-wrap break-all', getLineColor(line))}>
                {line}
              </span>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
