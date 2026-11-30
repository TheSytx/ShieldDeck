import * as React from 'react';
import * as SwitchPrimitive from '@radix-ui/react-switch';
import { cn } from '@/lib/utils';

export const Switch = React.forwardRef<
  React.ComponentRef<typeof SwitchPrimitive.Root>,
  React.ComponentPropsWithoutRef<typeof SwitchPrimitive.Root>
>(({ className, ...props }, ref) => (
  <SwitchPrimitive.Root
    ref={ref}
    className={cn(
      'peer inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border border-[#27272a] bg-[#09090b] transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[#05d7a0] disabled:cursor-not-allowed disabled:opacity-50 data-[state=checked]:border-[#10b981] data-[state=checked]:bg-[#10b981]',
      className,
    )}
    {...props}
  >
    <SwitchPrimitive.Thumb
      className={cn(
        'pointer-events-none block h-3.5 w-3.5 rounded-full bg-zinc-400 transition-transform data-[state=checked]:translate-x-4 data-[state=checked]:bg-zinc-950 data-[state=unchecked]:translate-x-0.5',
      )}
    />
  </SwitchPrimitive.Root>
));
Switch.displayName = SwitchPrimitive.Root.displayName;
