import * as React from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import type { ServerDto } from '@shielddeck/shared';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useToast } from '@/components/ui/toast';
import { api } from '@/lib/api';

interface TargetModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  servers: ServerDto[];
  defaultServerId?: number;
}

export function TargetModal({
  open,
  onOpenChange,
  servers,
  defaultServerId,
}: TargetModalProps) {
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [serverId, setServerId] = React.useState<string>('');
  const [type, setType] = React.useState<'docker' | 'nodejs'>('nodejs');
  const [identifier, setIdentifier] = React.useState('');
  const [name, setName] = React.useState('');
  const [lockfile, setLockfile] = React.useState<
    'package-lock.json' | 'pnpm-lock.yaml' | 'yarn.lock'
  >('package-lock.json');

  React.useEffect(() => {
    if (!open) return;
    const initial = defaultServerId ?? servers[0]?.id;
    setServerId(initial ? String(initial) : '');
    setType('nodejs');
    setIdentifier('');
    setName('');
    setLockfile('package-lock.json');
  }, [open, defaultServerId, servers]);

  const mutation = useMutation({
    mutationFn: () =>
      api.targets.create({
        serverId: Number(serverId),
        type,
        identifier: identifier.trim(),
        name: name.trim() || undefined,
        lockfile: type === 'nodejs' ? lockfile : undefined,
        pinned: true,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['targets'] });
      queryClient.invalidateQueries({ queryKey: ['servers'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      toast({
        variant: 'success',
        title: 'Custom target added',
        description: 'Target has been pinned and will be included in future scans.',
      });
      onOpenChange(false);
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Could not add target',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!serverId || !identifier.trim()) return;
    mutation.mutate();
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Add Custom Target</DialogTitle>
          <DialogDescription>
            Manually register a Node.js project directory or Docker image to track alongside discovered targets.
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-zinc-300">
                Server
              </label>
              <Select value={serverId} onValueChange={setServerId}>
                <SelectTrigger>
                  <SelectValue placeholder="Select server" />
                </SelectTrigger>
                <SelectContent>
                  {servers.map((srv) => (
                    <SelectItem key={srv.id} value={String(srv.id)}>
                      {srv.name} ({srv.host})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-zinc-300">
                Target Layer
              </label>
              <Select
                value={type}
                onValueChange={(v) => setType(v as 'docker' | 'nodejs')}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="nodejs">Node.js Project</SelectItem>
                  <SelectItem value="docker">Docker Image</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-zinc-300">
              {type === 'nodejs' ? 'Remote Project Directory' : 'Docker Image Reference'}
            </label>
            <Input
              required
              value={identifier}
              onChange={(e) => setIdentifier(e.target.value)}
              placeholder={
                type === 'nodejs'
                  ? '/srv/apps/billing-api'
                  : 'ghcr.io/org/service:1.4.2'
              }
              className="font-mono text-xs"
            />
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-zinc-300">
                Display Name (optional)
              </label>
              <Input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={type === 'nodejs' ? 'billing-api' : 'billing-service'}
              />
            </div>

            {type === 'nodejs' ? (
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  Lockfile Format
                </label>
                <Select
                  value={lockfile}
                  onValueChange={(v) =>
                    setLockfile(
                      v as 'package-lock.json' | 'pnpm-lock.yaml' | 'yarn.lock',
                    )
                  }
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="package-lock.json">package-lock.json</SelectItem>
                    <SelectItem value="pnpm-lock.yaml">pnpm-lock.yaml</SelectItem>
                    <SelectItem value="yarn.lock">yarn.lock</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            ) : (
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  Registry Access
                </label>
                <div className="flex h-9 items-center rounded-md border border-[#222226] bg-[#09090b] px-3 text-xs text-zinc-400">
                  Scanned centrally via Trivy
                </div>
              </div>
            )}
          </div>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenChange(false)}
            >
              Cancel
            </Button>
            <Button type="submit" disabled={mutation.isPending || !serverId}>
              {mutation.isPending ? 'Adding...' : 'Add Target'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
