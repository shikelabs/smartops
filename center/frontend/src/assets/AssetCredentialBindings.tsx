import { translate } from '../i18n';
import { useEffect, useState } from 'react';
import { Alert, Button, Checkbox, Descriptions, Empty, Form, Input, Modal, Popconfirm, Select, Space, Table, Tag, Tooltip, Typography } from 'antd';
import { Play, Plus, Star, Trash2 } from 'lucide-react';
import type { ReactNode } from 'react';
import type { AssetRow, CredentialRow } from './AssetManagement';
import { formatChinaTime } from '../time';

type ApiRequest = <T>(url: string, options?: RequestInit) => Promise<T>;
type BindingRow = {
  binding_id: string;
  asset_id: string;
  credential_id: string;
  protocol: string;
  purpose: string;
  username_override?: string | null;
  is_default: boolean;
  created_at?: string | null;
  updated_at?: string | null;
};
type ConnectionTestResult = {
  binding_id?: string | null;
  protocol: string;
  status: string;
  exit_code?: number | null;
  duration_ms?: number | null;
  stdout?: string;
  stderr?: string;
};
type BindingFormValues = { credential_id: string; protocol: string; purpose: string; username_override?: string; is_default?: boolean };
type Props = {
  asset: AssetRow;
  credentials: CredentialRow[];
  role: 'system_admin' | 'operations_user';
  working: boolean;
  request: ApiRequest;
  runAction: (successMessage: string, action: () => Promise<unknown>, refresh?: boolean) => Promise<unknown>;
};

function jsonRequest(method: 'POST' | 'PATCH' | 'DELETE', body?: unknown): RequestInit {
  return body === undefined ? { method } : { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
}

function formatTime(value?: string | null) {
  return formatChinaTime(value);
}

export function AssetCredentialBindings({ asset, credentials, role, working, request, runAction }: Props) {
  const [bindings, setBindings] = useState<BindingRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [testResult, setTestResult] = useState<ConnectionTestResult | null>(null);
  const [form] = Form.useForm<BindingFormValues>();
  const readonly = role !== 'system_admin' && role !== 'operations_user';

  async function loadBindings() {
    setLoading(true);
    try {
      const response = await request<{ items: BindingRow[] }>(`/api/assets/${asset.asset_id}/credential-bindings`);
      setBindings(response.items);
      setLoadError(null);
    } catch (error) {
      setBindings([]);
      setLoadError(error instanceof Error ? error.message : translate('couldNotLoadCredentialBindingsRefreshAnd'));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    setBindings([]);
    void loadBindings();
    setTestResult(null);
  }, [asset.asset_id]);

  function openAdd() {
    form.resetFields();
    form.setFieldsValue({ protocol: 'ssh', purpose: 'default', is_default: bindings.every((binding) => binding.protocol !== 'ssh') });
    setAdding(true);
  }

  async function addBinding(values: BindingFormValues) {
    const result = await runAction(translate('credentialLinkedToTheAsset'), () => request(`/api/assets/${asset.asset_id}/credential-bindings`, jsonRequest('POST', {
      ...values,
      username_override: values.username_override?.trim() || null,
      purpose: values.purpose.trim(),
    })));
    if (result !== null) {
      setAdding(false);
      void loadBindings();
    }
  }

  async function testConnection(binding: BindingRow) {
    setTestResult(null);
    const result = await runAction(translate('connectionTestCompleted'), () => request<ConnectionTestResult>(`/api/assets/${asset.asset_id}/connection-tests`, jsonRequest('POST', {
      binding_id: binding.binding_id,
      protocol: binding.protocol,
      timeout: 10,
    })), false);
    if (result !== null) setTestResult(result as ConnectionTestResult);
  }

  async function makeDefault(binding: BindingRow) {
    const result = await runAction(translate('defaultCredentialUpdated'), () => request(
      `/api/assets/${asset.asset_id}/credential-bindings/${binding.binding_id}`,
      jsonRequest('PATCH', { is_default: true }),
    ));
    if (result !== null) void loadBindings();
  }

  const legacyCredential = asset.credential_id ? credentials.find((item) => item.credential_id === asset.credential_id) : null;
  return <div className="asset-credential-bindings">
    {loadError ? <Alert type="warning" showIcon message={loadError} className="binding-alert" /> : null}
    {!bindings.length && asset.credential_id ? <Alert type="info" showIcon className="binding-alert" message={translate('legacyCredentialAwaitingMigration')} description={translate('theAssetStillReferencesTheLegacyCredential', { v0: legacyCredential?.name ?? asset.credential_id })} /> : null}
    <div className="binding-actions">
      <Typography.Text type="secondary">{translate('eachAssetCanHaveOneDefaultCredential')}</Typography.Text>
      {!readonly ? <Button type="primary" icon={<Plus size={16} />} onClick={openAdd}>{translate('addBinding')}</Button> : null}
    </div>
    <Table
      rowKey="binding_id"
      size="small"
      loading={loading}
      pagination={false}
      scroll={{ x: 900 }}
      locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={translate('noCredentialBindings')} /> }}
      dataSource={bindings}
      columns={[
        { title: translate('protocol'), dataIndex: 'protocol', width: 90 },
        { title: translate('purpose'), dataIndex: 'purpose', width: 110 },
        { title: translate('credentials'), dataIndex: 'credential_id', width: 176, render: (value: string) => credentials.find((credential) => credential.credential_id === value)?.name ?? value },
        { title: translate('account'), dataIndex: 'username_override', width: 126, render: (value: string | null | undefined, row: BindingRow) => value || credentials.find((credential) => credential.credential_id === row.credential_id)?.username || '-' },
        { title: translate('default'), dataIndex: 'is_default', width: 74, render: (value: boolean) => value ? <Tag color="blue">{translate('default')}</Tag> : '-' },
        { title: translate('status'), width: 94, render: (_, row: BindingRow) => {
          const credential = credentials.find((item) => item.credential_id === row.credential_id);
          return <Tag color={credential?.is_active ? 'green' : 'default'}>{credential ? credential.is_active ? translate('enabled') : translate('disabled') : translate('missingCredential')}</Tag>;
        } },
        { title: translate('updated'), dataIndex: 'updated_at', width: 168, render: formatTime },
        { title: translate('actions'), fixed: 'right', width: readonly ? 56 : 164, render: (_, row: BindingRow) => <Space size={2}>
          {!readonly ? <TooltipButton title={translate('testConnection')} icon={<Play size={15} />} onClick={() => void testConnection(row)} loading={working} /> : null}
          {!readonly && !row.is_default ? <TooltipButton title={translate('setAsDefault')} icon={<Star size={15} />} onClick={() => void makeDefault(row)} loading={working} /> : null}
          {!readonly ? <Popconfirm title={translate('removeThisCredentialBinding')} description={translate('ifYouRemoveTheDefaultSshCredential')} okText={translate('remove')} cancelText={translate('cancel')} okButtonProps={{ danger: true }} onConfirm={() => void (async () => { const result = await runAction(translate('credentialBindingRemoved'), () => request(`/api/assets/${asset.asset_id}/credential-bindings/${row.binding_id}`, jsonRequest('DELETE'))); if (result !== null) void loadBindings(); })()}><TooltipButton title={translate('unlink')} icon={<Trash2 size={15} />} danger /></Popconfirm> : null}
        </Space> },
      ]}
    />
    {testResult ? <Descriptions className="connection-test-result" title={translate('latestConnectionTest')} column={1} bordered size="small">
      <Descriptions.Item label={translate('status')}><Tag color={testResult.status === 'success' ? 'green' : 'red'}>{testResult.status === 'success' ? translate('successful') : translate('failed')}</Tag></Descriptions.Item>
      <Descriptions.Item label={translate('protocol')}>{testResult.protocol}</Descriptions.Item>
      <Descriptions.Item label={translate('exitCode')}>{testResult.exit_code ?? '-'}</Descriptions.Item>
      <Descriptions.Item label={translate('duration')}>{testResult.duration_ms == null ? '-' : `${testResult.duration_ms} ms`}</Descriptions.Item>
      <Descriptions.Item label={translate('standardOutput')}><pre className="connection-output">{testResult.stdout || '-'}</pre></Descriptions.Item>
      <Descriptions.Item label={translate('errorOutput')}><pre className="connection-output">{testResult.stderr || '-'}</pre></Descriptions.Item>
    </Descriptions> : null}
    <Modal title={translate('addCredentialBindingFor', { v0: asset.hostname })} open={adding} confirmLoading={working} okText={translate('saveBinding')} cancelText={translate('cancel')} onCancel={() => setAdding(false)} onOk={() => form.submit()}>
      <Form form={form} layout="vertical" requiredMark={false} onFinish={addBinding}>
        <Form.Item name="credential_id" label={translate('credentials')} rules={[{ required: true, message: translate('selectAnAvailableCredential') }]}><Select options={credentials.filter((credential) => credential.is_active).map((credential) => ({ value: credential.credential_id, label: `${credential.name}${credential.username ? ` (${credential.username})` : ''}` }))} /></Form.Item>
        <Form.Item name="protocol" label={translate('protocol')} rules={[{ required: true, message: translate('selectAProtocol') }]}><Select options={['ssh', 'https', 'http', 'snmp', 'jdbc'].map((value) => ({ value, label: value.toUpperCase() }))} /></Form.Item>
        <Form.Item name="purpose" label={translate('purpose')} rules={[{ required: true, message: translate('enterAPurpose') }]}><Input placeholder="default" /></Form.Item>
        <Form.Item name="username_override" label={translate('overrideUsername')}><Input placeholder={translate('leaveBlankToUseTheUsernameSaved')} /></Form.Item>
        <Form.Item name="is_default" valuePropName="checked"><Checkbox>{translate('setAsTheDefaultCredentialForThis')}</Checkbox></Form.Item>
      </Form>
    </Modal>
  </div>;
}

function TooltipButton({ title, icon, onClick, loading, danger }: { title: string; icon: ReactNode; onClick?: () => void; loading?: boolean; danger?: boolean }) {
  return <Tooltip title={title}><Button type="text" size="small" danger={danger} icon={icon} aria-label={title} onClick={onClick} loading={loading} /></Tooltip>;
}
