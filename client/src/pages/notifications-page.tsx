import * as React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Bell, Pencil, Plus, Send, Trash2 } from 'lucide-react';
import type {
  NotificationChannelDto,
  NotificationChannelType,
} from '@shielddeck/shared';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { LoadingSpinner } from '@/components/ui/loading-spinner';
import { Spinner } from '@/components/ui/spinner';
import { InfoTooltip } from '@/components/ui/tooltip';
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
import { Switch } from '@/components/ui/switch';
import { useToast } from '@/components/ui/toast';
import { api } from '@/lib/api';
import { formatRelativeTime } from '@/lib/utils';

export function NotificationsPage() {
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [modalOpen, setModalOpen] = React.useState(false);
  const [editingChannel, setEditingChannel] =
    React.useState<NotificationChannelDto | null>(null);
  const [name, setName] = React.useState('');
  const [type, setType] = React.useState<NotificationChannelType>('discord');
  const [minSeverity, setMinSeverity] = React.useState<'CRITICAL' | 'HIGH'>(
    'HIGH',
  );
  const [fixableOnly, setFixableOnly] = React.useState(true);
  const [newOnly, setNewOnly] = React.useState(true);
  const [webhookUrl, setWebhookUrl] = React.useState('');
  const [secretHeader, setSecretHeader] = React.useState('');
  const [botToken, setBotToken] = React.useState('');
  const [chatId, setChatId] = React.useState('');
  const [testingId, setTestingId] = React.useState<number | null>(null);
  const [channelToDelete, setChannelToDelete] =
    React.useState<NotificationChannelDto | null>(null);

  const channelsQuery = useQuery({
    queryKey: ['notifications'],
    queryFn: api.notifications.list,
  });

  const resetForm = () => {
    setEditingChannel(null);
    setName('');
    setType('discord');
    setMinSeverity('HIGH');
    setFixableOnly(true);
    setNewOnly(true);
    setWebhookUrl('');
    setSecretHeader('');
    setBotToken('');
    setChatId('');
  };

  const openEditModal = (ch: NotificationChannelDto) => {
    setEditingChannel(ch);
    setName(ch.name);
    setType(ch.type);
    setMinSeverity(ch.minSeverity);
    setFixableOnly(ch.fixableOnly);
    setNewOnly(ch.newOnly);
    setWebhookUrl('');
    setSecretHeader('');
    setBotToken('');
    setChatId('');
    setModalOpen(true);
  };

  const saveMutation = useMutation({
    mutationFn: () => {
      if (editingChannel) {
        return api.notifications.update(editingChannel.id, {
          name: name.trim(),
          type,
          minSeverity,
          fixableOnly,
          newOnly,
          webhookUrl:
            type !== 'telegram' && webhookUrl.trim()
              ? webhookUrl.trim()
              : undefined,
          secretHeader:
            type === 'webhook' && secretHeader.trim()
              ? secretHeader.trim()
              : undefined,
          botToken:
            type === 'telegram' && botToken.trim()
              ? botToken.trim()
              : undefined,
          chatId:
            type === 'telegram' && chatId.trim() ? chatId.trim() : undefined,
        });
      }
      return api.notifications.create({
        name: name.trim(),
        type,
        enabled: true,
        minSeverity,
        fixableOnly,
        newOnly,
        webhookUrl: type !== 'telegram' ? webhookUrl.trim() : undefined,
        secretHeader:
          type === 'webhook' ? secretHeader.trim() || undefined : undefined,
        botToken: type === 'telegram' ? botToken.trim() : undefined,
        chatId: type === 'telegram' ? chatId.trim() : undefined,
      });
    },
    onSuccess: () => {
      const wasEditing = Boolean(editingChannel);
      queryClient.invalidateQueries({ queryKey: ['notifications'] });
      toast({
        variant: 'success',
        title: wasEditing
          ? 'Notification channel updated'
          : 'Notification channel added',
        description: wasEditing
          ? 'Channel settings saved.'
          : 'Webhook credentials encrypted with AES-256-GCM.',
      });
      setModalOpen(false);
      resetForm();
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: editingChannel
          ? 'Failed to update channel'
          : 'Failed to create channel',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: number; enabled: boolean }) =>
      api.notifications.update(id, { enabled }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['notifications'] });
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Failed to update channel',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: number) => api.notifications.remove(id),
    onSuccess: () => {
      setChannelToDelete(null);
      queryClient.invalidateQueries({ queryKey: ['notifications'] });
      toast({ variant: 'info', title: 'Channel deleted' });
    },
    onError: (err) => {
      toast({
        variant: 'error',
        title: 'Failed to delete channel',
        description: err instanceof Error ? err.message : 'Request failed',
      });
    },
  });

  const handleTest = async (id: number) => {
    setTestingId(id);
    try {
      const res = await api.notifications.test(id);
      queryClient.invalidateQueries({ queryKey: ['notifications'] });
      toast({
        variant: 'success',
        title: 'Test alert sent',
        description: res.message,
      });
    } catch (err) {
      queryClient.invalidateQueries({ queryKey: ['notifications'] });
      toast({
        variant: 'error',
        title: 'Test alert failed',
        description: err instanceof Error ? err.message : 'Delivery error',
      });
    } finally {
      setTestingId(null);
    }
  };

  const channels = channelsQuery.data?.channels ?? [];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">
            Alert Notifications
          </h1>
          <p className="mt-0.5 text-xs text-zinc-400">
            Receive real-time alerts via Discord, Telegram, or Generic Webhook only when new Critical/High vulnerabilities appear.
          </p>
        </div>

        <Button
          className="h-9"
          onClick={() => {
            resetForm();
            setModalOpen(true);
          }}
        >
          <Plus className="h-4 w-4" />
          Add Channel
        </Button>
      </div>

      {channelsQuery.isLoading || !channelsQuery.data ? (
        <Card>
          <CardContent className="p-0">
            <LoadingSpinner label="Loading notification channels..." className="py-20" />
          </CardContent>
        </Card>
      ) : channels.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center py-14 text-center">
            <Bell className="h-8 w-8 text-zinc-600" />
            <p className="mt-3 text-sm font-medium text-zinc-200">
              No notification channels configured
            </p>
            <p className="mt-1 max-w-sm text-xs text-zinc-500">
              Connect Discord, Telegram, or a custom webhook to get notified when scheduled or manual scans detect new fixable Critical/High CVEs.
            </p>
            <Button
              className="mt-4 h-9"
              onClick={() => {
                resetForm();
                setModalOpen(true);
              }}
            >
              <Plus className="h-4 w-4" />
              Add First Channel
            </Button>
          </CardContent>
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {channels.map((ch) => (
            <Card key={ch.id}>
              <CardContent className="p-4 space-y-3.5">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center gap-2">
                      <h3 className="truncate text-sm font-semibold text-zinc-100">
                        {ch.name}
                      </h3>
                      <span className="rounded border border-[#222226] bg-[#09090b] px-1.5 py-0.5 font-mono text-[10px] uppercase text-[#05d7a0]">
                        {ch.type}
                      </span>
                    </div>
                    <p className="truncate font-mono text-[11px] text-zinc-500">
                      {ch.maskedTarget}
                    </p>
                  </div>
                  <Switch
                    checked={ch.enabled}
                    onCheckedChange={(checked) =>
                      toggleMutation.mutate({ id: ch.id, enabled: checked })
                    }
                  />
                </div>

                <div className="flex flex-wrap items-center gap-2 text-[11px] text-zinc-400">
                  <span className="rounded border border-[#222226] bg-[#09090b] px-2 py-0.5">
                    Min severity: <strong className="text-zinc-200">{ch.minSeverity}</strong>
                  </span>
                  <span className="rounded border border-[#222226] bg-[#09090b] px-2 py-0.5">
                    {ch.fixableOnly ? 'Fixable only' : 'All advisories'}
                  </span>
                  <span className="rounded border border-[#222226] bg-[#09090b] px-2 py-0.5">
                    {ch.newOnly ? 'New CVEs only' : 'Every scan'}
                  </span>
                </div>

                {ch.lastError && (
                  <p className="rounded border border-red-500/30 bg-red-500/10 px-2.5 py-1.5 text-[11px] text-red-300">
                    {ch.lastError}
                  </p>
                )}

                <div className="flex items-center justify-between border-t border-[#222226] pt-3">
                  <span className="text-[11px] text-zinc-500">
                    Last sent: {formatRelativeTime(ch.lastSentAt)}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={testingId === ch.id}
                      onClick={() => handleTest(ch.id)}
                    >
                      {testingId === ch.id ? (
                        <Spinner />
                      ) : (
                        <Send className="h-3.5 w-3.5 shrink-0 text-[#05d7a0]" />
                      )}
                      Send Test
                    </Button>
                    <InfoTooltip content="Edit channel">
                      <Button
                        size="sm"
                        variant="secondary"
                        aria-label="Edit channel"
                        onClick={() => openEditModal(ch)}
                      >
                        <Pencil className="h-3.5 w-3.5 shrink-0" />
                        Edit
                      </Button>
                    </InfoTooltip>
                    <InfoTooltip content="Delete channel">
                      <Button
                        size="icon-sm"
                        variant="ghost"
                        aria-label="Delete channel"
                        className="border border-transparent text-zinc-500 hover:border-red-500/30 hover:bg-red-500/10 hover:text-red-400"
                        onClick={() => setChannelToDelete(ch)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </InfoTooltip>
                  </div>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      {/* Create / Edit Channel Modal */}
      <Dialog
        open={modalOpen}
        onOpenChange={(open) => {
          setModalOpen(open);
          if (!open) resetForm();
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {editingChannel
                ? 'Edit Notification Channel'
                : 'Add Notification Channel'}
            </DialogTitle>
            <DialogDescription>
              Webhook URLs and bot tokens are encrypted with AES-256-GCM before being saved to SQLite.
            </DialogDescription>
          </DialogHeader>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              saveMutation.mutate();
            }}
            className="space-y-4"
          >
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  Channel Name
                </label>
                <Input
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Security Ops Discord"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  Provider
                </label>
                <Select
                  value={type}
                  onValueChange={(v) => setType(v as NotificationChannelType)}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="discord">Discord Webhook</SelectItem>
                    <SelectItem value="telegram">Telegram Bot</SelectItem>
                    <SelectItem value="webhook">Generic Webhook</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            {editingChannel && editingChannel.type === type && (
              <p className="rounded border border-[#222226] bg-[#09090b] px-2.5 py-1.5 font-mono text-[11px] text-zinc-400">
                Current target: <span className="text-zinc-200">{editingChannel.maskedTarget}</span>
              </p>
            )}

            {type === 'telegram' ? (
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-zinc-300">
                    Bot Token
                  </label>
                  <Input
                    required={!editingChannel || editingChannel.type !== 'telegram'}
                    type="password"
                    value={botToken}
                    onChange={(e) => setBotToken(e.target.value)}
                    placeholder={
                      editingChannel && editingChannel.type === 'telegram'
                        ? 'Leave blank to keep existing'
                        : '123456:ABC-DEF...'
                    }
                    className="font-mono text-xs"
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-zinc-300">
                    Chat ID
                  </label>
                  <Input
                    required={!editingChannel || editingChannel.type !== 'telegram'}
                    value={chatId}
                    onChange={(e) => setChatId(e.target.value)}
                    placeholder={
                      editingChannel && editingChannel.type === 'telegram'
                        ? 'Leave blank to keep existing'
                        : '-1001234567890'
                    }
                    className="font-mono text-xs"
                  />
                </div>
              </div>
            ) : (
              <div className="space-y-3">
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-zinc-300">
                    Webhook URL
                  </label>
                  <Input
                    required={!editingChannel || editingChannel.type !== type}
                    type="url"
                    value={webhookUrl}
                    onChange={(e) => setWebhookUrl(e.target.value)}
                    placeholder={
                      editingChannel && editingChannel.type === type
                        ? 'Leave blank to keep existing'
                        : type === 'discord'
                          ? 'https://discord.com/api/webhooks/...'
                          : 'https://hooks.example.com/security'
                    }
                    className="font-mono text-xs"
                  />
                </div>
                {type === 'webhook' && (
                  <div className="space-y-1.5">
                    <label className="block text-xs font-medium text-zinc-300">
                      Secret Header (optional, sent as X-ShieldDeck-Secret)
                    </label>
                    <Input
                      type="password"
                      value={secretHeader}
                      onChange={(e) => setSecretHeader(e.target.value)}
                      placeholder={
                        editingChannel && editingChannel.type === 'webhook'
                          ? 'Leave blank to keep existing'
                          : 'Optional shared secret'
                      }
                    />
                  </div>
                )}
              </div>
            )}

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  Minimum Severity
                </label>
                <Select
                  value={minSeverity}
                  onValueChange={(v) =>
                    setMinSeverity(v as 'CRITICAL' | 'HIGH')
                  }
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="HIGH">High & Critical</SelectItem>
                    <SelectItem value="CRITICAL">Critical only</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  Fixable Filter
                </label>
                <label className="flex h-9 cursor-pointer items-center justify-between rounded-md border border-[#222226] bg-[#09090b] px-3 text-xs text-zinc-200">
                  <span>Fixable CVEs only</span>
                  <Switch
                    checked={fixableOnly}
                    onCheckedChange={setFixableOnly}
                  />
                </label>
              </div>
            </div>

            <label className="flex h-9 cursor-pointer items-center justify-between rounded-md border border-[#222226] bg-[#09090b] px-3 text-xs text-zinc-200">
              <span>Notify only on newly detected CVEs</span>
              <Switch checked={newOnly} onCheckedChange={setNewOnly} />
            </label>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => {
                  setModalOpen(false);
                  resetForm();
                }}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={saveMutation.isPending}>
                {saveMutation.isPending
                  ? 'Saving...'
                  : editingChannel
                    ? 'Save Changes'
                    : 'Create Channel'}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={Boolean(channelToDelete)}
        onOpenChange={(open) => {
          if (!open) setChannelToDelete(null);
        }}
        title="Delete Notification Channel"
        description={
          channelToDelete
            ? `Delete "${channelToDelete.name}"? ShieldDeck will stop delivering vulnerability alerts to this endpoint.`
            : ''
        }
        confirmLabel="Delete Channel"
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (channelToDelete) {
            deleteMutation.mutate(channelToDelete.id);
          }
        }}
      />
    </div>
  );
}
