import * as React from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Check, Copy, KeyRound, Lock, ShieldCheck, User } from 'lucide-react';
import { BrandLogo } from '@/components/brand-logo';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { useToast } from '@/components/ui/toast';
import { api } from '@/lib/api';

export function SetupPage() {
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [setupToken, setSetupToken] = React.useState('');
  const [username, setUsername] = React.useState('admin');
  const [password, setPassword] = React.useState('');
  const [confirmPassword, setConfirmPassword] = React.useState('');
  const [copiedCmd, setCopiedCmd] = React.useState(false);

  const mutation = useMutation({
    mutationFn: () =>
      api.auth.setup({
        setupToken: setupToken.trim(),
        username: username.trim(),
        password,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['auth-status'] });
      toast({
        variant: 'success',
        title: 'Administrator account created',
        description: 'Welcome to ShieldDeck.',
      });
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Setup failed',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!setupToken.trim()) {
      toast({
        variant: 'error',
        title: 'Setup token required',
        description: 'Enter the one-time setup token from container logs.',
      });
      return;
    }
    if (password.length < 8) {
      toast({
        variant: 'error',
        title: 'Password too short',
        description: 'Use at least 8 characters.',
      });
      return;
    }
    if (password !== confirmPassword) {
      toast({
        variant: 'error',
        title: 'Passwords do not match',
        description: 'Re-enter your password to confirm.',
      });
      return;
    }
    mutation.mutate();
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#09090b] px-4 py-10">
      <div className="w-full max-w-md rounded-lg border border-[#222226] bg-[#111113] p-6">
        <div className="mb-6 flex flex-col items-start gap-4">
          <BrandLogo />
          <div>
            <h1 className="text-lg font-semibold text-zinc-100">
              Initial Setup
            </h1>
            <p className="mt-1 text-xs text-zinc-400">
              Create the local administrator account to protect your SSH credentials and vulnerability reports.
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-zinc-300">
              Setup Token
            </label>
            <div className="relative">
              <KeyRound className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-zinc-500" />
              <Input
                required
                autoComplete="off"
                spellCheck={false}
                value={setupToken}
                onChange={(e) => setSetupToken(e.target.value)}
                className="pl-9 font-mono text-xs"
                placeholder="Paste one-time token from container logs"
              />
            </div>
            <div className="flex items-center justify-between gap-2 text-[11px] text-zinc-500">
              <span>
                Retrieve your one-time token from container logs:{' '}
                <code className="rounded border border-[#222226] bg-[#09090b] px-1.5 py-0.5 font-mono text-[10.5px] text-zinc-300">
                  docker logs shielddeck
                </code>
              </span>
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard.writeText('docker logs shielddeck');
                  setCopiedCmd(true);
                  setTimeout(() => setCopiedCmd(false), 1800);
                }}
                className="inline-flex shrink-0 items-center gap-1 rounded border border-[#222226] bg-[#141417] px-1.5 py-0.5 text-[10.5px] text-zinc-400 transition-colors hover:border-[#2e2e34] hover:text-zinc-200"
              >
                {copiedCmd ? (
                  <Check className="h-3 w-3 text-[#05d7a0]" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
                {copiedCmd ? 'Copied' : 'Copy'}
              </button>
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-zinc-300">
              Admin Username
            </label>
            <div className="relative">
              <User className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-zinc-500" />
              <Input
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="pl-9"
                placeholder="admin"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-zinc-300">
              Password
            </label>
            <div className="relative">
              <Lock className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-zinc-500" />
              <Input
                required
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="pl-9"
                placeholder="Minimum 8 characters"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-zinc-300">
              Confirm Password
            </label>
            <div className="relative">
              <ShieldCheck className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-zinc-500" />
              <Input
                required
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="pl-9"
                placeholder="Repeat password"
              />
            </div>
          </div>

          <Button
            type="submit"
            className="w-full h-9"
            disabled={mutation.isPending}
          >
            {mutation.isPending ? 'Creating Account...' : 'Create Administrator & Continue'}
          </Button>
        </form>

        <div className="mt-5 rounded-md border border-[#222226] bg-[#09090b] p-3 text-[11px] text-zinc-400">
          All SSH private keys, passphrases, and webhook URLs are encrypted locally with{' '}
          <span className="font-mono text-[#05d7a0]">AES-256-GCM</span>.
        </div>
      </div>
    </div>
  );
}
