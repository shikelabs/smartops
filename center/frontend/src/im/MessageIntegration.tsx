import { useState } from 'react';
import { Button, Card, Checkbox, Form, Input, Modal, Select, Space, Switch, Tag, Typography } from 'antd';
import { Bell, History, Plus, Send } from 'lucide-react';
import { languageOptions, type Locale, translate, useLanguage } from '../i18n';
import { GroupDeliveryHistory } from './GroupDeliveryHistory';

const providers = ['dingtalk', 'wecom', 'feishu', 'telegram'] as const;
type Provider = typeof providers[number];

export type IMChannelRow = {
  channel_id: string;
  channel_type: Provider;
  locale?: Locale;
  enabled: boolean;
  has_signing_secret: boolean;
};

type Props = {
  channels: IMChannelRow[];
  loading: boolean;
  working: boolean;
  canManage: boolean;
  request: (url: string, init?: RequestInit) => Promise<unknown>;
  runAction: (message: string, action: () => Promise<unknown>, refresh?: boolean) => Promise<unknown>;
};

function body(values: unknown, method = 'POST'): RequestInit {
  return { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(values) };
}

function ChannelForm({ working, request, runAction, onClose }: Pick<Props, 'working' | 'request' | 'runAction'> & {
  onClose: () => void;
}) {
  const { language } = useLanguage();
  const [form] = Form.useForm();
  const provider: Provider = Form.useWatch('channel_type', form) ?? 'dingtalk';
  const help = {
    dingtalk: translate('dingBotHelp'), wecom: translate('wecomBotHelp'),
    feishu: translate('larkBotHelp'), telegram: translate('telegramBotHelp'),
  };
  return (
    <Modal title={translate('addNotificationChannel')} open confirmLoading={working}
      onCancel={onClose} onOk={() => form.submit()} okText={translate('save')} cancelText={translate('cancel')}>
      <Form form={form} layout="vertical" preserve={false} autoComplete="off"
        initialValues={{ channel_type: 'dingtalk', enabled: true, locale: language }}
        onValuesChange={(change) => {
          if ('channel_type' in change) form.resetFields(['webhook_url', 'signing_secret', 'telegram_bot_token', 'telegram_chat_id']);
        }}
        onFinish={async (values) => {
          const saved = await runAction(translate('messagingChannelCreated'), () => request('/api/im/channels', body(values)));
          if (saved) onClose();
        }}>
        <Form.Item name="channel_type" label={translate('connectionType')} extra={help[provider]}>
          <Select options={providers.map(value => ({ value, label: translate(value) }))} />
        </Form.Item>
        {provider === 'telegram' ? <>
          <Form.Item name="telegram_bot_token" label={translate('telegramBotToken')} rules={[{ required: true }]}>
            <Input.Password autoComplete="new-password" spellCheck={false} />
          </Form.Item>
          <Form.Item name="telegram_chat_id" label={translate('telegramChatId')} rules={[{ required: true }]}>
            <Input autoComplete="off" spellCheck={false} placeholder={translate('telegramDestination')} />
          </Form.Item>
        </> : <>
          <Form.Item name="webhook_url" label={translate('webhookUrl')}
            rules={[{ required: true, message: translate('enterAWebhookUrl') }]}>
            <Input.Password autoComplete="new-password" spellCheck={false} placeholder={translate('pasteTheGroupBotWebhookUrlCenter')} />
          </Form.Item>
          {provider !== 'wecom' && (
            <Form.Item name="signing_secret" label={translate('signingSecret')}>
              <Input.Password autoComplete="new-password" placeholder={translate('requiredForSignedFeishuOrDingtalkRequests')} />
            </Form.Item>
          )}
        </>}
        <Form.Item name="locale" label={translate('deliveryLanguage')}><Select options={languageOptions} /></Form.Item>
        <Form.Item name="enabled" valuePropName="checked"><Checkbox>{translate('enableChannel')}</Checkbox></Form.Item>
      </Form>
    </Modal>
  );
}

export function MessageIntegration({ channels, loading, working, canManage, request, runAction }: Props) {
  const { t } = useLanguage();
  const [adding, setAdding] = useState(false);
  const [historyId, setHistoryId] = useState<string>();
  const history = channels.find(row => row.channel_id === historyId);
  return (
    <section className="single-panel group-reminders">
      <Card size="small">
        <header className="reminder-head">
          <div>
            <Typography.Title level={5}>{translate('notificationChannels')}</Typography.Title>
            <Typography.Text type="secondary">{translate('groupReminderIntro')}</Typography.Text>
          </div>
          {canManage && <Button type="primary" icon={<Plus size={16} />} onClick={() => setAdding(true)}>
            {translate('addNotificationChannel')}
          </Button>}
        </header>
        {!channels.length && !loading && (
          <div className="reminder-empty">
            <Bell size={24} />
            <strong>{translate('noGroupNotifications')}</strong>
            <span>{providers.map(provider => translate(provider)).join(' · ')}</span>
          </div>
        )}
        {channels.map(row => (
          <div className="reminder-row" key={row.channel_id}>
            <div>
              <Space wrap>
                <strong>{translate(row.channel_type)}</strong>
                <Tag color={row.enabled ? 'green' : 'default'}>{row.enabled ? translate('enabledLabel') : translate('disabled')}</Tag>
              </Space>
              <div className="reminder-id">{row.channel_id}{row.has_signing_secret ? ' · ' + translate('signedNotifications') : ''}</div>
            </div>
            <Space wrap>
              <Select aria-label={translate('eventLanguage', { v0: row.channel_id })} style={{ width: 116 }}
                disabled={!canManage || working} value={row.locale ?? 'zh-CN'} options={languageOptions}
                onChange={(locale: Locale) => runAction(translate('channelLanguageUpdated'), () =>
                  request(`/api/im/channels/${row.channel_id}/locale`, body({ locale }, 'PUT')))} />
              {canManage && <>
                <Button icon={<History size={14} />} onClick={() => setHistoryId(row.channel_id)}>
                  {t('deliveryHistory')}
                </Button>
                <Button icon={<Send size={14} />} disabled={working || !row.enabled}
                  onClick={() => runAction(translate('testMessageSent'), () =>
                    request(`/api/im/channels/${row.channel_id}/test`, body({})), false)}>
                  {translate('sendTest')}
                </Button>
                <Switch checked={row.enabled} disabled={working} aria-label={translate('toggleChannel', { v0: row.channel_id })}
                  onChange={(enabled) => runAction(enabled ? translate('channelResumed') : translate('channelPaused'), () =>
                    request(`/api/im/channels/${row.channel_id}/enabled`, body({ enabled }, 'PUT')))} />
              </>}
            </Space>
          </div>
        ))}
      </Card>
      {canManage && adding && (
        <ChannelForm working={working} request={request} runAction={runAction} onClose={() => setAdding(false)} />
      )}
      {canManage && history && (
        <GroupDeliveryHistory channel={history} request={request} onClose={() => setHistoryId(undefined)} />
      )}
    </section>
  );
}
