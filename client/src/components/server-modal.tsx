import * as React from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, Fingerprint, PlugZap, ShieldAlert, XCircle } from 'lucide-react';
import type { ServerDto, SshTestResult } from '@shielddeck/shared';
import { Button } from '@/components/ui/button';
import { Spinner } from '@/components/ui/spinner';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input, Textarea } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { useToast } from '@/components/ui/toast';
import { api } from '@/lib/api';

interface ServerModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  editingServer?: ServerDto | null;
}

export function ServerModal({
  open,
  onOpenChange,
  editingServer = null,
}: ServerModalProps) {
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [name, setName] = React.useState('');
  const [host, setHost] = React.useState('');
  const [port, setPort] = React.useState('22');
  const [username, setUsername] = React.useState('root');
  const [authType, setAuthType] = React.useState<'key' | 'password'>('key');
  const [credential, setCredential] = React.useState('');
  const [passphrase, setPassphrase] = React.useState('');
  const [scanRoots, setScanRoots] = React.useState('/srv,/opt,/home,/root,/var/www');
  const [scheduleEnabled, setScheduleEnabled] = React.useState(false);
  const [scheduleCron, setScheduleCron] = React.useState('0 3 * * *');
  const [testResult, setTestResult] = React.useState<SshTestResult | null>(null);
  const [verifiedHostKey, setVerifiedHostKey] = React.useState<{
    fingerprint: string;
    algorithm: string;
  } | null>(null);

  React.useEffect(() => {
    if (!open) return;
    setTestResult(null);
    setVerifiedHostKey(null);
    if (editingServer) {
      setName(editingServer.name);
      setHost(editingServer.host);
      setPort(String(editingServer.port));
      setUsername(editingServer.username);
      setAuthType(editingServer.authType);
      setCredential('');
      setPassphrase('');
      setScanRoots(editingServer.scanRoots);
      setScheduleEnabled(editingServer.scheduleEnabled);
      setScheduleCron(editingServer.scheduleCron ?? '0 3 * * *');
    } else {
      setName('');
      setHost('');
      setPort('22');
      setUsername('root');
      setAuthType('key');
      setCredential('');
      setPassphrase('');
      setScanRoots('/srv,/opt,/home,/root,/var/www');
      setScheduleEnabled(false);
      setScheduleCron('0 3 * * *');
    }
  }, [open, editingServer]);

  const testMutation = useMutation({
    mutationFn: async () => {
      if (editingServer && !credential.trim()) {
        return api.servers.testSaved(editingServer.id);
      }
      return api.servers.testRaw({
        host: host.trim(),
        port: Number(port) || 22,
        username: username.trim(),
        authType,
        credential,
        passphrase: passphrase || null,
      });
    },
    onSuccess: (res) => {
      setTestResult(res);
      if (res.ok && res.hostKeyFingerprint) {
        setVerifiedHostKey({
          fingerprint: res.hostKeyFingerprint,
          algorithm: res.hostKeyAlgorithm ?? 'unknown',
        });
      }
      if (editingServer && !credential.trim()) {
        queryClient.invalidateQueries({ queryKey: ['servers'] });
        queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      }
    },
    onError: (err) => {
      setTestResult({
        ok: false,
        latencyMs: 0,
        osName: null,
        osId: null,
        osVersion: null,
        kernel: null,
        dockerAvailable: false,
        dockerVersion: null,
        rebootRequired: false,
        rebootRequiredPkgs: [],
        hostKeyFingerprint: null,
        hostKeyAlgorithm: null,
        hostKeyMismatch: false,
        expectedHostKeyFingerprint: null,
        message: err instanceof Error ? err.message : 'Connection test failed',
      });
    },
  });

  const saveMutation = useMutation({
    mutationFn: () => {
      if (editingServer) {
        return api.servers.update(editingServer.id, {
          name: name.trim(),
          host: host.trim(),
          port: Number(port) || 22,
          username: username.trim(),
          authType,
          credential: credential.trim() ? credential : undefined,
          passphrase:
            authType === 'key' && passphrase.trim() ? passphrase : undefined,
          scanRoots: scanRoots.trim() || '/srv,/opt,/home,/root,/var/www',
          scheduleEnabled,
          scheduleCron: scheduleEnabled ? scheduleCron.trim() : null,
          hostKeyFingerprint: verifiedHostKey?.fingerprint,
          hostKeyAlgorithm: verifiedHostKey?.algorithm,
        });
      }
      return api.servers.create({
        name: name.trim(),
        host: host.trim(),
        port: Number(port) || 22,
        username: username.trim(),
        authType,
        credential,
        passphrase: authType === 'key' && passphrase.trim() ? passphrase : null,
        scanRoots: scanRoots.trim() || '/srv,/opt,/home,/root,/var/www',
        scheduleEnabled,
        scheduleCron: scheduleEnabled ? scheduleCron.trim() : null,
        hostKeyFingerprint: verifiedHostKey?.fingerprint ?? null,
        hostKeyAlgorithm: verifiedHostKey?.algorithm ?? null,
      });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['servers'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      toast({
        variant: 'success',
        title: editingServer ? 'Server updated' : 'Server added',
        description: `${name.trim()} credentials stored encrypted with AES-256-GCM.`,
      });
      onOpenChange(false);
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: editingServer ? 'Failed to update server' : 'Failed to add server',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const canTest =
    Boolean(host.trim() && username.trim()) &&
    (Boolean(credential.trim()) || Boolean(editingServer));

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingServer && !credential.trim()) {
      toast({
        variant: 'error',
        title: 'Credentials required',
        description: 'Provide an SSH private key or password before saving.',
      });
      return;
    }
    saveMutation.mutate();
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle>
            {editingServer ? `Edit Server — ${editingServer.name}` : 'Add VPS Server'}
          </DialogTitle>
          <DialogDescription>
            Agentless SSH access. Credentials are encrypted with AES-256-GCM at rest and never exposed in API responses.
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-zinc-300">
                Server Name
              </label>
              <Input
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="prod-vps-01"
              />
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-zinc-300">
                Host / IP Address
              </label>
              <Input
                required
                value={host}
                onChange={(e) => {
                  setHost(e.target.value);
                  setVerifiedHostKey(null);
                  setTestResult(null);
                }}
                placeholder="203.0.113.42 or vps.example.com"
                className="font-mono text-xs"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-zinc-300">
                SSH Port
              </label>
              <Input
                required
                type="number"
                min={1}
                max={65535}
                value={port}
                onChange={(e) => {
                  setPort(e.target.value);
                  setVerifiedHostKey(null);
                  setTestResult(null);
                }}
                className="font-mono text-xs"
              />
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-zinc-300">
                Username
              </label>
              <Input
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="ubuntu"
                className="font-mono text-xs"
              />
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-zinc-300">
                Authentication
              </label>
              <Select
                value={authType}
                onValueChange={(v) => setAuthType(v as 'key' | 'password')}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="key">SSH Private Key</SelectItem>
                  <SelectItem value="password">SSH Password</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          {authType === 'key' ? (
            <div className="space-y-3">
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  SSH Private Key{' '}
                  {editingServer && (
                    <span className="font-normal text-zinc-500">
                      (leave empty to keep existing key)
                    </span>
                  )}
                </label>
                <Textarea
                  required={!editingServer}
                  value={credential}
                  onChange={(e) => setCredential(e.target.value)}
                  placeholder="-----BEGIN OPENSSH PRIVATE KEY-----&#10;..."
                  className="min-h-[104px] font-mono text-xs"
                />
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-zinc-300">
                    Key Passphrase (optional)
                  </label>
                  <Input
                    type="password"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                    placeholder={
                      editingServer?.hasPassphrase
                        ? 'Leave empty to keep existing'
                        : 'Optional passphrase'
                    }
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-zinc-300">
                    Node.js Discovery Roots
                  </label>
                  <Input
                    value={scanRoots}
                    onChange={(e) => setScanRoots(e.target.value)}
                    placeholder="/srv,/opt,/home,/root,/var/www"
                    className="font-mono text-xs"
                  />
                  <p className="text-[11px] text-zinc-500">
                    Includes <span className="font-mono text-zinc-400">/root</span> and the SSH user&apos;s <span className="font-mono text-zinc-400">$HOME</span> automatically.
                  </p>
                </div>
              </div>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  SSH Password{' '}
                  {editingServer && (
                    <span className="font-normal text-zinc-500">(optional)</span>
                  )}
                </label>
                <Input
                  required={!editingServer}
                  type="password"
                  value={credential}
                  onChange={(e) => setCredential(e.target.value)}
                  placeholder={
                    editingServer ? 'Leave empty to keep existing' : 'Enter password'
                  }
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  Node.js Discovery Roots
                </label>
                <Input
                  value={scanRoots}
                  onChange={(e) => setScanRoots(e.target.value)}
                  placeholder="/srv,/opt,/home,/root,/var/www"
                  className="font-mono text-xs"
                />
                <p className="text-[11px] text-zinc-500">
                  Includes <span className="font-mono text-zinc-400">/root</span> and the SSH user&apos;s <span className="font-mono text-zinc-400">$HOME</span> automatically.
                </p>
              </div>
            </div>
          )}

          <div className="rounded-md border border-[#222226] bg-[#09090b] p-3">
            <div className="flex items-center justify-between gap-4">
              <div>
                <p className="text-xs font-medium text-zinc-200">
                  Per-Server Scheduled Scan
                </p>
                <p className="text-[11px] text-zinc-500">
                  Run automatic scans for this server on a custom cron schedule.
                </p>
              </div>
              <Switch
                checked={scheduleEnabled}
                onCheckedChange={setScheduleEnabled}
              />
            </div>

            {scheduleEnabled && (
              <div className="mt-3 space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  Cron Expression
                </label>
                <Input
                  value={scheduleCron}
                  onChange={(e) => setScheduleCron(e.target.value)}
                  placeholder="0 3 * * *"
                  className="font-mono text-xs"
                />
              </div>
            )}
          </div>

          {editingServer?.hostKeyFingerprint && !testResult && (
            <div className="rounded-md border border-[#222226] bg-[#09090b] p-3 text-xs">
              <div className="flex items-start gap-2">
                <Fingerprint className="mt-0.5 h-4 w-4 shrink-0 text-[#05d7a0]" />
                <div className="min-w-0 flex-1 space-y-1">
                  <p className="font-medium text-zinc-200">
                    Pinned SSH Host Key
                    {editingServer.hostKeyAlgorithm && (
                      <span className="ml-1.5 font-mono text-[10.5px] font-normal text-zinc-400">
                        ({editingServer.hostKeyAlgorithm})
                      </span>
                    )}
                  </p>
                  <p className="break-all font-mono text-[11px] text-zinc-400">
                    {editingServer.hostKeyFingerprint}
                  </p>
                </div>
              </div>
            </div>
          )}

          {testResult && (
            <div
              className={`rounded-md border p-3 text-xs ${
                testResult.ok
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-zinc-200'
                  : 'border-red-500/30 bg-red-500/10 text-red-300'
              }`}
            >
              <div className="flex items-start gap-2">
                {testResult.ok ? (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#05d7a0]" />
                ) : testResult.hostKeyMismatch ? (
                  <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[#ef4444]" />
                ) : (
                  <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#ef4444]" />
                )}
                <div className="min-w-0 flex-1 space-y-2">
                  <p className="font-medium">{testResult.message}</p>
                  {testResult.ok && (
                    <div className="flex flex-wrap gap-3 text-[11px] text-zinc-400">
                      <span>OS: {testResult.osName ?? 'Unknown'}</span>
                      <span>
                        Docker:{' '}
                        {testResult.dockerAvailable
                          ? `Available (${testResult.dockerVersion})`
                          : 'Not detected'}
                      </span>
                      <span>Latency: {testResult.latencyMs}ms</span>
                    </div>
                  )}
                  {testResult.ok && testResult.hostKeyFingerprint && (
                    <div className="rounded border border-[#222226] bg-[#09090b] px-2.5 py-2">
                      <div className="flex items-center gap-1.5 text-[10.5px] font-medium text-zinc-300">
                        <Fingerprint className="h-3.5 w-3.5 shrink-0 text-[#05d7a0]" />
                        <span>
                          SSH Host Key Fingerprint
                          {testResult.hostKeyAlgorithm
                            ? ` (${testResult.hostKeyAlgorithm})`
                            : ''}
                        </span>
                      </div>
                      <p className="mt-1 break-all font-mono text-[11px] text-[#05d7a0]">
                        {testResult.hostKeyFingerprint}
                      </p>
                      <p className="mt-1 text-[10.5px] text-zinc-500">
                        This fingerprint will be pinned on save (TOFU) and verified on every future connection.
                      </p>
                    </div>
                  )}
                  {testResult.hostKeyMismatch &&
                    testResult.expectedHostKeyFingerprint &&
                    testResult.hostKeyFingerprint && (
                      <div className="space-y-1 rounded border border-red-500/30 bg-[#09090b] px-2.5 py-2 font-mono text-[10.5px]">
                        <div className="break-all text-zinc-400">
                          Expected:{' '}
                          <span className="text-zinc-200">
                            {testResult.expectedHostKeyFingerprint}
                          </span>
                        </div>
                        <div className="break-all text-red-400">
                          Received:{' '}
                          <span className="text-red-300">
                            {testResult.hostKeyFingerprint}
                          </span>
                        </div>
                      </div>
                    )}
                </div>
              </div>
            </div>
          )}

          <DialogFooter className="justify-between sm:justify-between">
            <Button
              type="button"
              variant="secondary"
              disabled={!canTest || testMutation.isPending}
              onClick={() => testMutation.mutate()}
            >
              {testMutation.isPending ? (
                <Spinner />
              ) : (
                <PlugZap className="h-3.5 w-3.5 shrink-0 text-[#05d7a0]" />
              )}
              Test Connection
            </Button>

            <div className="flex items-center gap-2">
              <Button
                type="button"
                variant="outline"
                onClick={() => onOpenChange(false)}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={saveMutation.isPending}>
                {saveMutation.isPending
                  ? 'Saving...'
                  : editingServer
                    ? 'Save Changes'
                    : 'Add Server'}
              </Button>
            </div>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
