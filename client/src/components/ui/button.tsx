import * as React from 'react';
import { Slot } from '@radix-ui/react-slot';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '@/lib/utils';

const buttonVariants = cva(
  'inline-flex cursor-pointer items-center justify-center gap-2 whitespace-nowrap rounded-md text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[#05d7a0] disabled:pointer-events-none disabled:cursor-not-allowed',
  {
    variants: {
      variant: {
        default:
          'bg-[#10b981] text-zinc-950 hover:bg-[#05d7a0] font-semibold disabled:bg-[#18181b] disabled:text-[#71717a] disabled:border disabled:border-[#222226]',
        secondary:
          'border border-[#222226] bg-[#111113] text-zinc-200 hover:bg-[#18181b] hover:text-zinc-50 hover:border-[#2e2e34] disabled:bg-[#18181b] disabled:text-[#71717a] disabled:border-[#222226]',
        outline:
          'border border-[#222226] bg-[#09090b] text-zinc-200 hover:bg-[#18181b] hover:text-zinc-50 hover:border-[#2e2e34] disabled:opacity-50',
        ghost:
          'text-zinc-400 hover:bg-[#18181b] hover:text-zinc-100 disabled:opacity-50',
        destructive:
          'border border-red-500/30 bg-red-500/10 text-red-400 hover:border-red-500/50 hover:bg-red-500/20 hover:text-red-300 disabled:opacity-50',
      },
      size: {
        default: 'h-9 px-3.5',
        sm: 'h-8 px-2.5 text-xs',
        lg: 'h-10 px-4 text-sm',
        icon: 'h-9 w-9',
        'icon-sm': 'h-8 w-8',
      },
    },
    defaultVariants: {
      variant: 'default',
      size: 'default',
    },
  },
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {
  asChild?: boolean;
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, asChild = false, ...props }, ref) => {
    const Comp = asChild ? Slot : 'button';
    return (
      <Comp
        ref={ref}
        className={cn(buttonVariants({ variant, size }), className)}
        {...props}
      />
    );
  },
);
Button.displayName = 'Button';
