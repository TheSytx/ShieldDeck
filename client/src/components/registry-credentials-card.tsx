import * as React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  CheckCircle2,
  Container,
  KeyRound,
  Pencil,
  PlugZap,
  Plus,
  Trash2,
  XCircle,
} from 'lucide-react';
import type {
  RegistryCredentialDto,
  RegistryTestResult,
} from '@shielddeck/shared';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { LoadingSpinner } from '@/components/ui/loading-spinner';
import { Spinner } from '@/components/ui/spinner';
import { InfoTooltip } from '@/components/ui/tooltip';
import { useToast } from '@/components/ui/toast';
import { api } from '@/lib/api';
import { cn } from '@/lib/utils';

type RegistryPreset = 'ghcr.io' | 'docker.io' | 'quay.io' | 'custom';

const PRESETS: Array<{ id: RegistryPreset; label: string; defaultName: string }> = [
  { id: 'ghcr.io', label: 'ghcr.io', defaultName: 'GitHub GHCR' },
  { id: 'docker.io', label: 'docker.io', defaultName: 'Docker Hub' },
  { id: 'quay.io', label: 'quay.io', defaultName: 'Quay.io' },
  { id: 'custom', label: 'Custom', defaultName: 'Private Registry' },
];

export function RegistryCredentialsCard() {
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const registriesQuery = useQuery({
    queryKey: ['registries'],
    queryFn: api.registries.list,
  });

  const [modalOpen, setModalOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<RegistryCredentialDto | null>(null);
  const [toDelete, setToDelete] = React.useState<RegistryCredentialDto | null>(null);

  const [preset, setPreset] = React.useState<RegistryPreset>('ghcr.io');
  const [name, setName] = React.useState('GitHub GHCR');
  const [registry, setRegistry] = React.useState('ghcr.io');
  const [username, setUsername] = React.useState('');
  const [secret, setSecret] = React.useState('');
  const [testingModal, setTestingModal] = React.useState(false);
  const [testResult, setTestResult] = React.useState<RegistryTestResult | null>(null);
  const [testingRowId, setTestingRowId] = React.useState<number | null>(null);

  const openCreateModal = () => {
    setEditing(null);
    setPreset('ghcr.io');
    setName('GitHub GHCR');
    setRegistry('ghcr.io');
    setUsername('');
    setSecret('');
    setTestResult(null);
    setModalOpen(true);
  };

  const openEditModal = (item: RegistryCredentialDto) => {
    setEditing(item);
    const matchedPreset = PRESETS.find((p) => p.id === item.registry)?.id ?? 'custom';
    setPreset(matchedPreset);
    setName(item.name);
    setRegistry(item.registry);
    setUsername(item.username);
    setSecret('');
    setTestResult(null);
    setModalOpen(true);
  };

  const handleSelectPreset = (nextPreset: RegistryPreset) => {
    setPreset(nextPreset);
    setTestResult(null);
    const info = PRESETS.find((p) => p.id === nextPreset);
    if (nextPreset === 'custom') {
      if (['ghcr.io', 'docker.io', 'quay.io'].includes(registry)) {
        setRegistry('');
      }
      if (!editing && ['GitHub GHCR', 'Docker Hub', 'Quay.io'].includes(name)) {
        setName('Private Registry');
      }
    } else if (info) {
      setRegistry(nextPreset);
      if (
        !editing &&
        (!name || PRESETS.some((p) => p.defaultName === name))
      ) {
        setName(info.defaultName);
      }
    }
  };

  const saveMutation = useMutation({
    mutationFn: () => {
      if (editing) {
        return api.registries.update(editing.id, {
          name: name.trim(),
          registry: registry.trim(),
          username: username.trim(),
          secret: secret.trim() ? secret : undefined,
        });
      }
      return api.registries.create({
        name: name.trim(),
        registry: registry.trim(),
        username: username.trim(),
        secret,
      });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['registries'] });
      toast({
        variant: 'success',
        title: editing ? 'Registry credential updated' : 'Registry credential saved',
        description: 'Access token encrypted with AES-256-GCM.',
      });
      setModalOpen(false);
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Failed to save registry credential',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: number) => api.registries.remove(id),
    onSuccess: () => {
      setToDelete(null);
      queryClient.invalidateQueries({ queryKey: ['registries'] });
      toast({ variant: 'info', title: 'Registry credential removed' });
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Failed to delete credential',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const handleTestModal = async () => {
    setTestingModal(true);
    setTestResult(null);
    try {
      const res = await api.registries.test({
        id: editing?.id,
        registry: registry.trim(),
        username: username.trim(),
        secret: secret.trim() ? secret : undefined,
      });
      setTestResult(res);
    } catch (err) {
      setTestResult({
        ok: false,
        registry: registry.trim(),
        status: null,
        latencyMs: 0,
        message: err instanceof Error ? err.message : 'Test request failed',
      });
    } finally {
      setTestingModal(false);
    }
  };

  const handleTestSaved = async (item: RegistryCredentialDto) => {
    setTestingRowId(item.id);
    try {
      const res = await api.registries.testSaved(item.id);
      toast({
        variant: res.ok ? 'success' : 'error',
        title: res.ok
          ? `${item.registry}: Authenticated`
          : `${item.registry}: Authentication failed`,
        description: res.message,
      });
    } catch (err) {
      toast({
        variant: 'error',
        title: `${item.registry}: Test failed`,
        description: err instanceof Error ? err.message : 'Request failed',
      });
    } finally {
      setTestingRowId(null);
    }
  };

  const registries = registriesQuery.data?.registries ?? [];
  const isGhcr = registry.trim().toLowerCase() === 'ghcr.io' || preset === 'ghcr.io';

  return (
    <>
      <Card>
        <CardHeader className="flex-wrap gap-3">
          <div className="flex items-center gap-2">
            <Container className="h-4 w-4 text-[#05d7a0]" />
            <div>
              <CardTitle>Private Registry Credentials</CardTitle>
              <CardDescription>
                Authenticate Trivy image scans and Docker digest update checks against GHCR, Docker Hub, Quay, or custom private registries.
              </CardDescription>
            </div>
          </div>

          <Button size="sm" className="h-9 shrink-0" onClick={openCreateModal}>
            <Plus className="h-4 w-4" />
            Add Registry
          </Button>
        </CardHeader>

        <CardContent>
          {registriesQuery.isLoading ? (
            <LoadingSpinner label="Loading registry credentials..." className="py-10" />
          ) : registries.length === 0 ? (
            <div className="rounded-md border border-dashed border-[#27272a] bg-[#09090b] px-4 py-8 text-center">
              <KeyRound className="mx-auto h-6 w-6 text-zinc-600" />
              <p className="mt-2 text-xs font-medium text-zinc-300">
                No private registry credentials configured
              </p>
              <p className="mt-1 text-[11px] text-zinc-500">
                Add credentials for <code className="font-mono text-zinc-300">ghcr.io</code> or private registries to scan private images and avoid Docker Hub pull limits.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-[#222226] rounded-md border border-[#222226] bg-[#09090b]">
              {registries.map((item) => (
                <div
                  key={item.id}
                  className="flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5 text-xs"
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-zinc-100">
                        {item.name}
                      </span>
                      <span className="rounded border border-[#27272a] bg-[#141417] px-1.5 py-0.5 font-mono text-[10.5px] text-[#05d7a0]">
                        {item.registry}
                      </span>
                      {item.hasSecret && (
                        <span className="rounded border border-emerald-500/25 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-300">
                          Encrypted token saved
                        </span>
                      )}
                    </div>
                    <p className="font-mono text-[11px] text-zinc-500">
                      User: {item.username}
                    </p>
                  </div>

                  <div className="flex shrink-0 items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="secondary"
                      className="h-7 px-2.5 text-[11px]"
                      disabled={testingRowId === item.id}
                      onClick={() => handleTestSaved(item)}
                    >
                      {testingRowId === item.id ? (
                        <Spinner className="h-3.5 w-3.5 text-[#05d7a0]" />
                      ) : (
                        <PlugZap className="h-3 w-3 text-[#05d7a0]" />
                      )}
                      Test
                    </Button>
                    <InfoTooltip content="Edit credential">
                      <Button
                        size="icon-sm"
                        variant="ghost"
                        className="h-7 w-7 border border-transparent hover:border-[#2e2e34] hover:bg-[#18181b]"
                        aria-label="Edit credential"
                        onClick={() => openEditModal(item)}
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </Button>
                    </InfoTooltip>
                    <InfoTooltip content="Delete credential">
                      <Button
                        size="icon-sm"
                        variant="ghost"
                        className="h-7 w-7 border border-transparent text-zinc-500 hover:border-red-500/30 hover:bg-red-500/10 hover:text-red-400"
                        aria-label="Delete credential"
                        onClick={() => setToDelete(item)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </InfoTooltip>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Create / Edit Registry Credential Modal */}
      <Dialog open={modalOpen} onOpenChange={setModalOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {editing ? 'Edit Registry Credential' : 'Add Registry Credential'}
            </DialogTitle>
            <DialogDescription>
              Tokens are encrypted with AES-256-GCM and injected only via isolated environment variables during Trivy scans.
            </DialogDescription>
          </DialogHeader>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              saveMutation.mutate();
            }}
            className="space-y-4"
          >
            {/* Quick Presets */}
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-zinc-300">
                Registry Preset
              </label>
              <div className="grid grid-cols-4 gap-1.5">
                {PRESETS.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => handleSelectPreset(p.id)}
                    className={cn(
                      'h-9 cursor-pointer rounded-md border px-2 font-mono text-xs transition-colors',
                      preset === p.id
                        ? 'border-[#10b981] bg-[#141417] text-[#05d7a0]'
                        : 'border-[#222226] bg-[#09090b] text-zinc-400 hover:border-[#2e2e34] hover:text-zinc-200',
                    )}
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  Label
                </label>
                <Input
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="GitHub GHCR"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  Registry Host
                </label>
                <Input
                  required
                  value={registry}
                  onChange={(e) => setRegistry(e.target.value)}
                  placeholder="ghcr.io"
                  className="font-mono text-xs"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  Username
                </label>
                <Input
                  required
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder={isGhcr ? 'github-username' : 'registry-user'}
                  className="font-mono text-xs"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  Access Token / Password
                </label>
                <Input
                  required={!editing}
                  type="password"
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  placeholder={
                    editing ? 'Leave blank to keep saved token' : 'ghp_... / PAT'
                  }
                  className="font-mono text-xs"
                />
              </div>
            </div>

            {isGhcr && (
              <p className="rounded-md border border-[#222226] bg-[#09090b] px-3 py-2 text-[11px] text-zinc-400">
                Use a GitHub Personal Access Token (classic) with{' '}
                <code className="font-mono text-[#05d7a0]">read:packages</code>{' '}
                scope.
              </p>
            )}

            {testResult && (
              <div
                className={cn(
                  'flex items-start gap-2 rounded-md border px-3 py-2 text-xs',
                  testResult.ok
                    ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-200'
                    : 'border-red-500/35 bg-red-500/10 text-red-200',
                )}
              >
                {testResult.ok ? (
                  <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#05d7a0]" />
                ) : (
                  <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-400" />
                )}
                <span>{testResult.message}</span>
              </div>
            )}

            <DialogFooter className="flex-wrap justify-between gap-2 sm:justify-between">
              <Button
                type="button"
                variant="secondary"
                disabled={
                  testingModal ||
                  !registry.trim() ||
                  !username.trim() ||
                  (!editing && !secret.trim())
                }
                onClick={handleTestModal}
              >
                {testingModal ? (
                  <Spinner className="h-3.5 w-3.5 text-[#05d7a0]" />
                ) : (
                  <PlugZap className="h-3.5 w-3.5 text-[#05d7a0]" />
                )}
                Test Connection
              </Button>

              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => setModalOpen(false)}
                >
                  Cancel
                </Button>
                <Button type="submit" disabled={saveMutation.isPending}>
                  {saveMutation.isPending ? (
                    <>
                      <Spinner />
                      Saving...
                    </>
                  ) : editing ? (
                    'Save Changes'
                  ) : (
                    'Save Registry'
                  )}
                </Button>
              </div>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={Boolean(toDelete)}
        onOpenChange={(open) => {
          if (!open) setToDelete(null);
        }}
        title="Delete Registry Credential"
        description={
          toDelete
            ? `Remove stored credentials for "${toDelete.name}" (${toDelete.registry})? Private images from this registry will no longer be authenticated during scans.`
            : ''
        }
        confirmLabel="Delete Credential"
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (toDelete) deleteMutation.mutate(toDelete.id);
        }}
      />
    </>
  );
}
