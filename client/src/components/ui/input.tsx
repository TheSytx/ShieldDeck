import * as React from 'react';
import { cn } from '@/lib/utils';

export const Input = React.forwardRef<
  HTMLInputElement,
  React.InputHTMLAttributes<HTMLInputElement>
>(({ className, ...props }, ref) => (
  <input
    ref={ref}
    className={cn(
      'flex h-9 w-full rounded-md border border-[#222226] bg-[#09090b] px-3 py-1 text-sm text-zinc-100 placeholder:text-zinc-500 transition-colors hover:border-[#2e2e34] focus-visible:outline-none focus-visible:border-[#10b981] focus-visible:ring-1 focus-visible:ring-[#05d7a0]/40 disabled:cursor-not-allowed disabled:opacity-50',
      className,
    )}
    {...props}
  />
));
Input.displayName = 'Input';

export const Textarea = React.forwardRef<
  HTMLTextAreaElement,
  React.TextareaHTMLAttributes<HTMLTextAreaElement>
>(({ className, ...props }, ref) => (
  <textarea
    ref={ref}
    className={cn(
      'flex min-h-[88px] w-full rounded-md border border-[#222226] bg-[#09090b] px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-500 transition-colors hover:border-[#2e2e34] focus-visible:outline-none focus-visible:border-[#10b981] focus-visible:ring-1 focus-visible:ring-[#05d7a0]/40 disabled:cursor-not-allowed disabled:opacity-50',
      className,
    )}
    {...props}
  />
));
Textarea.displayName = 'Textarea';
