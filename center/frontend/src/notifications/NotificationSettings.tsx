import { languageOptions, type Locale, translate } from '../i18n';
import { useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Empty,
  Form,
  Input,
  InputNumber,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
} from 'antd';
import { Plus, RefreshCcw, Send, Settings2, Trash2 } from 'lucide-react';
import { formatChinaTime } from '../time';

type ApiRequest = <T>(url: string, options?: RequestInit) => Promise<T>;

type SMTPConfiguration = {
  configured: boolean;
  host: string;
  port: number;
  tls_mode: 'none' | 'starttls' | 'smtps';
  username?: string | null;
  sender: string;
  reply_to?: string | null;
  enabled: boolean;
  password_configured: boolean;
};

type NotificationPolicies = {
  recipient_groups: Record<string, string[]>;
  event_groups: Record<string, string[]>;
  enabled_events: Record<string, boolean>;
  event_locales?: Record<string, Locale>;
};

type DeliveryRow = {
  delivery_id: string;
  event_type: string;
  recipient_count: number;
  subject: string;
  status: string;
  attempts: number;
  last_error_type?: string | null;
  created_at: string;
  delivered_at?: string | null;
};

type SMTPFormValues = Omit<SMTPConfiguration, 'configured' | 'password_configured'> & {
  password?: string;
  test_recipient?: string;
};

type PolicyFormValues = {
  groups: Array<{ name: string; recipients: string }>;
  enabled_events: Record<string, boolean>;
  event_locales?: Record<string, Locale>;
  event_groups: Record<string, string[]>;
};

type Props = {
  role: 'system_admin' | 'operations_user';
  working: boolean;
  request: ApiRequest;
  runAction: (successMessage: string, action: () => Promise<unknown>, refresh?: boolean) => Promise<unknown>;
};

const eventOptions = () => ([
  { key: 'high_incident', label: translate('highRiskIncidents'), description: translate('notifyWhenAnInspectionFindsANew') },
  { key: 'pending_approval', label: translate('pendingApproval'), description: translate('notifyWhenAPlaybookApprovalRequestIs') },
  { key: 'action_result', label: translate('executionResult'), description: translate('notifyWhenAnApprovedActionFinishes') },
  { key: 'weekly_report', label: translate('weeklyReport'), description: translate('sendTheFullReportAfterGeneration') },
] as const);

const eventText = (): Record<string, string> => (Object.fromEntries(eventOptions().map((item) => [item.key, item.label])));
const deliveryStatusText = (): Record<string, string> => ({
  pending: translate('pendingDelivery'),
  sending: translate('sending'),
  retryable: translate('awaitingRetry'),
  delivered: translate('delivered'),
  failed: translate('failed'),
});

function jsonRequest(method: 'PUT' | 'POST', body: unknown): RequestInit {
  return { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
}

function statusColor(status: string) {
  if (status === 'delivered') return 'green';
  if (status === 'failed') return 'red';
  if (status === 'retryable') return 'gold';
  return 'blue';
}

function policyFormValue(policies: NotificationPolicies): PolicyFormValues {
  return {
    groups: Object.entries(policies.recipient_groups).map(([name, recipients]) => ({ name, recipients: recipients.join(', ') })),
    enabled_events: policies.enabled_events,
    event_locales: Object.fromEntries(eventOptions().map(({ key }) => [key, policies.event_locales?.[key] ?? 'zh-CN'])),
    event_groups: policies.event_groups,
  };
}

function policyPayload(values: PolicyFormValues): NotificationPolicies {
  const recipientGroups = Object.fromEntries(
    (values.groups ?? []).map((group) => [
      group.name.trim(),
      group.recipients.split(/[,，;；\s]+/).map((item) => item.trim()).filter(Boolean),
    ]),
  );
  return {
    recipient_groups: recipientGroups,
    event_groups: values.event_groups ?? {},
    enabled_events: values.enabled_events ?? {},
    event_locales: values.event_locales,
  };
}

export function NotificationSettings({ role, working, request, runAction }: Props) {
  const [smtpForm] = Form.useForm<SMTPFormValues>();
  const [policyForm] = Form.useForm<PolicyFormValues>();
  const [configuration, setConfiguration] = useState<SMTPConfiguration | null>(null);
  const [deliveries, setDeliveries] = useState<DeliveryRow[]>([]);
  const [groupNames, setGroupNames] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const readonly = role !== 'system_admin';

  async function load() {
    setLoading(true);
    try {
      const [smtp, policies, deliveryResponse] = await Promise.all([
        request<SMTPConfiguration>('/api/notification-channels/smtp'),
        request<NotificationPolicies>('/api/notification-policies'),
        request<{ items: DeliveryRow[] }>('/api/notification-deliveries'),
      ]);
      setConfiguration(smtp);
      setDeliveries(deliveryResponse.items);
      setGroupNames(Object.keys(policies.recipient_groups));
      smtpForm.setFieldsValue({
        host: smtp.host,
        port: smtp.port,
        tls_mode: smtp.tls_mode,
        username: smtp.username,
        sender: smtp.sender,
        reply_to: smtp.reply_to,
        enabled: smtp.enabled,
        password: undefined,
      });
      policyForm.setFieldsValue(policyFormValue(policies));
      setLoadError(null);
    } catch (error) {
      setLoadError(error instanceof Error ? error.message : translate('couldNotLoadNotificationSettings'));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function saveSMTP(values: SMTPFormValues) {
    const { test_recipient: _testRecipient, ...payload } = values;
    if (!payload.password?.trim()) delete payload.password;
    const result = await runAction(
      translate('smtpSettingsSaved'),
      () => request<SMTPConfiguration>('/api/notification-channels/smtp', jsonRequest('PUT', payload)),
      false,
    );
    if (result) void load();
  }

  async function testSMTP() {
    const recipient = smtpForm.getFieldValue('test_recipient')?.trim();
    await runAction(
      recipient ? translate('testEmailSent') : translate('smtpConnectionSucceeded'),
      () => request('/api/notification-channels/smtp/test', jsonRequest('POST', { recipient: recipient || null })),
      false,
    );
    void load();
  }

  async function savePolicies(values: PolicyFormValues) {
    const result = await runAction(
      translate('emailNotificationPolicySaved'),
      () => request('/api/notification-policies', jsonRequest('PUT', policyPayload(values))),
      false,
    );
    if (result) void load();
  }

  async function retryDelivery(delivery: DeliveryRow) {
    await runAction(
      translate('emailQueuedForDeliveryAgain'),
      () => request(`/api/notification-deliveries/${delivery.delivery_id}/retry`, jsonRequest('POST', {})),
      false,
    );
    void load();
  }

  return (
    <section className="notification-settings" aria-label={translate('notifications')}>
      {loadError ? <Alert type="error" showIcon message={loadError} action={<Button size="small" onClick={() => void load()}>{translate('reload')}</Button>} /> : null}

      <div className="settings-section">
        <div className="settings-heading">
          <div>
            <Typography.Title level={5}>{translate('smtpMailServer')}</Typography.Title>
            <Typography.Text type="secondary">{translate('centerEncryptsPasswordsUsingItsMasterKey')}</Typography.Text>
          </div>
          <Tag color={configuration?.enabled ? 'green' : 'default'}>{configuration?.enabled ? translate('enabledLabel') : translate('disabledLabel')}</Tag>
        </div>
        <Form form={smtpForm} layout="vertical" className="smtp-settings-form" disabled={readonly} onFinish={(values) => void saveSMTP(values)}>
          <Form.Item name="host" label={translate('serverAddress')} rules={[{ required: true, message: translate('enterTheSmtpServerAddress') }]}><Input placeholder="smtp.example.com" /></Form.Item>
          <Form.Item name="port" label={translate('port')} rules={[{ required: true }]}><InputNumber min={1} max={65535} className="full-width" /></Form.Item>
          <Form.Item name="tls_mode" label={translate('connectionSecurity')} rules={[{ required: true }]}>
            <Select options={[{ value: 'starttls', label: 'STARTTLS' }, { value: 'smtps', label: 'SMTPS' }, { value: 'none', label: translate('unencrypted') }]} />
          </Form.Item>
          <Form.Item name="username" label={translate('signInAccount')}><Input autoComplete="off" placeholder={translate('optional')} /></Form.Item>
          <Form.Item name="password" label={translate('signInPassword')} extra={configuration?.password_configured ? translate('savedLeaveBlankToKeepTheExisting') : translate('requiredForAccountAuthentication')}>
            <Input.Password autoComplete="new-password" placeholder={configuration?.password_configured ? translate('storedSecurely') : translate('enterThePassword')} />
          </Form.Item>
          <Form.Item name="sender" label={translate('senderAddress')} rules={[{ required: true, type: 'email', message: translate('enterAValidSenderAddress') }]}><Input /></Form.Item>
          <Form.Item name="reply_to" label={translate('replyToAddress')} rules={[{ type: 'email', message: translate('enterAValidReplyToAddress') }]}><Input placeholder={translate('optional')} /></Form.Item>
          <Form.Item name="enabled" label={translate('enableEmailDelivery')} valuePropName="checked"><Switch /></Form.Item>
          <Form.Item name="test_recipient" label={translate('testRecipient')} rules={[{ type: 'email', message: translate('enterAValidTestRecipientAddress') }]}><Input placeholder={translate('leaveBlankToTestConnectionAndAuthentication')} /></Form.Item>
          <div className="settings-actions">
            <Button icon={<Send size={16} />} disabled={readonly || !configuration?.configured} loading={working} onClick={() => void testSMTP()}>{translate('testConnection')}</Button>
            <Button type="primary" htmlType="submit" icon={<Settings2 size={16} />} disabled={readonly} loading={working}>{translate('saveSettings')}</Button>
          </div>
        </Form>
      </div>

      <div className="settings-section">
        <div className="settings-heading">
          <div>
            <Typography.Title level={5}>{translate('recipientGroupsAndPolicies')}</Typography.Title>
            <Typography.Text type="secondary">{translate('createRecipientGroupsThenAssignThemTo')}</Typography.Text>
          </div>
        </div>
        <Form
          form={policyForm}
          layout="vertical"
          disabled={readonly}
          onValuesChange={(_, values: PolicyFormValues) => {
            setGroupNames((values.groups ?? []).map((item) => item.name?.trim()).filter(Boolean));
          }}
          onFinish={(values) => void savePolicies(values)}
        >
          <Form.List name="groups">
            {(fields, { add, remove }) => (
              <div className="recipient-groups">
                <div className="recipient-group-heading"><strong>{translate('recipientGroups')}</strong><Button size="small" icon={<Plus size={15} />} onClick={() => add({ name: '', recipients: '' })}>{translate('addRecipientGroup')}</Button></div>
                {fields.length === 0 ? <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={translate('noRecipientGroups')} /> : null}
                {fields.map((field) => (
                  <div className="recipient-group-row" key={field.key}>
                    <Form.Item {...field} name={[field.name, 'name']} label={translate('groupName')} rules={[{ required: true, message: translate('enterAGroupName') }]}><Input /></Form.Item>
                    <Form.Item {...field} name={[field.name, 'recipients']} label={translate('recipientAddresses')} rules={[{ required: true, message: translate('enterAtLeastOneRecipientAddress') }]}><Input placeholder={translate('separateAddressesWithCommas')} /></Form.Item>
                    <Button className="recipient-group-remove" danger type="text" icon={<Trash2 size={16} />} aria-label={translate('removeRecipientGroup')} onClick={() => remove(field.name)} />
                  </div>
                ))}
              </div>
            )}
          </Form.List>

          <div className="notification-policy-list">
            {eventOptions().map((event) => (
              <div className="notification-policy-row" key={event.key}>
                <div className="policy-copy"><strong>{event.label}</strong><Typography.Text type="secondary">{event.description}</Typography.Text></div>
                <Form.Item name={['enabled_events', event.key]} valuePropName="checked" noStyle><Switch aria-label={translate('enableEvent', { v0: event.label })} /></Form.Item>
                <Form.Item name={['event_locales', event.key]} noStyle>
                  <Select aria-label={translate('eventLanguage', { v0: event.label })} options={languageOptions} />
                </Form.Item>
                <Form.Item name={['event_groups', event.key]} noStyle><Select mode="multiple" placeholder={translate('selectRecipientGroups')} options={groupNames.map((name) => ({ value: name, label: name }))} /></Form.Item>
              </div>
            ))}
          </div>
          <div className="settings-actions"><Button type="primary" htmlType="submit" disabled={readonly} loading={working}>{translate('saveNotificationPolicy')}</Button></div>
        </Form>
      </div>

      <div className="settings-section">
        <div className="settings-heading">
          <div><Typography.Title level={5}>{translate('deliveryHistory')}</Typography.Title><Typography.Text type="secondary">{translate('deliveryRetriesUpToFourTimesFailure')}</Typography.Text></div>
          <Button icon={<RefreshCcw size={16} />} loading={loading} onClick={() => void load()}>{translate('refresh')}</Button>
        </div>
        <Table
          rowKey="delivery_id"
          size="small"
          loading={loading}
          dataSource={deliveries}
          locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={translate('noEmailDeliveryHistory')} /> }}
          scroll={{ x: 860 }}
          pagination={{ pageSize: 10, showSizeChanger: false, showTotal: (total) => translate('totalRecords', { v0: total }) }}
          columns={[
            { title: translate('created'), dataIndex: 'created_at', width: 168, render: formatChinaTime },
            { title: translate('typeLabel'), dataIndex: 'event_type', width: 100, render: (value: string) => eventText()[value] ?? value },
            { title: translate('subject'), dataIndex: 'subject', ellipsis: true },
            { title: translate('recipients'), dataIndex: 'recipient_count', width: 82 },
            { title: translate('status'), dataIndex: 'status', width: 100, render: (value: string) => <Tag color={statusColor(value)}>{deliveryStatusText()[value] ?? value}</Tag> },
            { title: translate('attempts'), dataIndex: 'attempts', width: 92 },
            { title: translate('failureType'), dataIndex: 'last_error_type', width: 140, render: (value?: string | null) => value ?? '-' },
            { title: translate('actions'), width: 88, render: (_, row: DeliveryRow) => row.status === 'failed' && !readonly ? <Button size="small" loading={working} onClick={() => void retryDelivery(row)}>{translate('resend')}</Button> : '-' },
          ]}
        />
      </div>
    </section>
  );
}
