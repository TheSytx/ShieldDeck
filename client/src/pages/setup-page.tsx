import * as React from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Lock, ShieldCheck, User } from 'lucide-react';
import { BrandLogo } from '@/components/brand-logo';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { useToast } from '@/components/ui/toast';
import { api } from '@/lib/api';

export function SetupPage() {
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [username, setUsername] = React.useState('admin');
  const [password, setPassword] = React.useState('');
  const [confirmPassword, setConfirmPassword] = React.useState('');

  const mutation = useMutation({
    mutationFn: () => api.auth.setup({ username: username.trim(), password }),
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
