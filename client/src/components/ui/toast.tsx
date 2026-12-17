import * as React from 'react';
import { Toaster, toast as sonnerToast } from 'sonner';
import { AlertCircle, CheckCircle2, Info } from 'lucide-react';

export interface ToastOptions {
  title: string;
  description?: string;
  variant: 'success' | 'error' | 'info';
}

interface ToastContextValue {
  toast: (options: ToastOptions) => void;
}

const ToastContext = React.createContext<ToastContextValue | null>(null);

function dispatchSonnerToast(options: ToastOptions): void {
  const isDemoReadOnly =
    options.variant === 'error' &&
    Boolean(options.description?.toLowerCase().includes('read-only demo mode'));

  if (isDemoReadOnly) {
    sonnerToast.info('Read-only demo mode', {
      description: 'Changes are disabled in this live demo environment.',
      duration: 3500,
    });
    return;
  }

  const config = {
    description: options.description,
    duration: 4000,
  };

  if (options.variant === 'success') {
    sonnerToast.success(options.title, config);
    return;
  }
  if (options.variant === 'error') {
    sonnerToast.error(options.title, config);
    return;
  }
  sonnerToast.info(options.title, config);
}

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const value = React.useMemo<ToastContextValue>(
    () => ({ toast: dispatchSonnerToast }),
    [],
  );

  return (
    <ToastContext.Provider value={value}>
      {children}
      <Toaster
        theme="dark"
        position="bottom-right"
        expand={false}
        visibleToasts={4}
        gap={10}
        icons={{
          success: <CheckCircle2 className="h-4 w-4 text-[#10b981]" />,
          error: <AlertCircle className="h-4 w-4 text-[#ef4444]" />,
          info: <Info className="h-4 w-4 text-zinc-400" />,
        }}
        toastOptions={{
          classNames: {
            toast:
              '!bg-[#111113] !border !border-[#222226] !text-zinc-100 !rounded-lg !shadow-2xl !shadow-black/70 !font-sans',
            title: '!text-[13px] !font-semibold !text-zinc-100',
            description: '!text-xs !text-zinc-400',
            success: '!border-[#222226]',
            error: '!border-red-500/35',
            info: '!border-[#222226]',
          },
        }}
      />
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const ctx = React.useContext(ToastContext);
  if (!ctx) {
    throw new Error('useToast must be used within ToastProvider');
  }
  return ctx;
}
