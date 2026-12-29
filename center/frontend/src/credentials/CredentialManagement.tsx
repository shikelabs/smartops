import { translate } from '../i18n';
import { useState } from 'react';
import { Button, Empty, Form, Input, Modal, Popconfirm, Select, Space, Table, Tag, Tooltip, Typography } from 'antd';
import { ClipboardCopy, KeyRound, Pencil, Plus, RefreshCw, Trash2 } from 'lucide-react';
import type { CredentialRow } from '../assets/AssetManagement';
import { formatChinaTime } from '../time';

type ApiRequest = <T>(url: string, options?: RequestInit) => Promise<T>;
type CredentialType = 'password' | 'private_key' | 'token' | 'api_key' | 'database' | 'cloud_access_key';
type EditorMode = 'create' | 'edit' | 'rotate';

type CredentialFormValues = {
  name?: string;
  username?: string;
  auth_type: CredentialType;
  password?: string;
  private_key?: string;
  passphrase?: string;
  token?: string;
  api_key?: string;
  database?: string;
  access_key_id?: string;
  secret_access_key?: string;
  session_token?: string;
};

type Props = {
  credentials: CredentialRow[];
  role: 'system_admin' | 'operations_user';
  loading: boolean;
  working: boolean;
  request: ApiRequest;
  runAction: (successMessage: string, action: () => Promise<unknown>, refresh?: boolean) => Promise<unknown>;
  copyText: (text: string, labelText?: string) => Promise<void>;
};

const credentialTypeText = (): Record<CredentialType, string> => ({
  password: translate('password'),
  private_key: translate('sshPrivateKey'),
  token: 'Token',
  api_key: 'API Key',
  database: translate('databaseAccount'),
  cloud_access_key: translate('cloudAccessKey'),
});

function jsonRequest(method: 'POST' | 'PATCH' | 'DELETE', body?: unknown): RequestInit {
  return body === undefined
    ? { method }
    : { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
}

function formatTime(value?: string | null) {
  return formatChinaTime(value);
}

function secretFor(values: CredentialFormValues, authType: CredentialType) {
  switch (authType) {
    case 'password': return { password: values.password ?? '' };
    case 'private_key': return values.passphrase ? { private_key: values.private_key ?? '', passphrase: values.passphrase } : { private_key: values.private_key ?? '' };
    case 'token': return { token: values.token ?? '' };
    case 'api_key': return { api_key: values.api_key ?? '' };
    case 'database': return values.database ? { password: values.password ?? '', database: values.database } : { password: values.password ?? '' };
    case 'cloud_access_key': return values.session_token
      ? { access_key_id: values.access_key_id ?? '', secret_access_key: values.secret_access_key ?? '', session_token: values.session_token }
      : { access_key_id: values.access_key_id ?? '', secret_access_key: values.secret_access_key ?? '' };
  }
}

function SecretFields({ authType }: { authType: CredentialType }) {
  if (authType === 'private_key') {
    return <>
      <Form.Item name="private_key" label={translate('sshPrivateKey')} rules={[{ required: true, message: translate('enterTheSshPrivateKey') }]}><Input.TextArea rows={6} placeholder={translate('pasteTheSshPrivateKeyWithIts')} autoComplete="new-password" /></Form.Item>
      <Form.Item name="passphrase" label={translate('passphraseOptional')}><Input.Password autoComplete="new-password" /></Form.Item>
    </>;
  }
  if (authType === 'token') return <Form.Item name="token" label="Token" rules={[{ required: true, message: translate('enterTheToken') }]}><Input.Password autoComplete="new-password" /></Form.Item>;
  if (authType === 'api_key') return <Form.Item name="api_key" label="API Key" rules={[{ required: true, message: translate('enterTheApiKey') }]}><Input.Password autoComplete="new-password" /></Form.Item>;
  if (authType === 'cloud_access_key') {
    return <>
      <Form.Item name="access_key_id" label="Access Key ID" rules={[{ required: true, message: translate('enterTheAccessKeyId') }]}><Input.Password autoComplete="new-password" /></Form.Item>
      <Form.Item name="secret_access_key" label="Secret Access Key" rules={[{ required: true, message: translate('enterTheSecretAccessKey') }]}><Input.Password autoComplete="new-password" /></Form.Item>
      <Form.Item name="session_token" label={translate('sessionTokenOptional')}><Input.Password autoComplete="new-password" /></Form.Item>
    </>;
  }
  return <>
    <Form.Item name="password" label={authType === 'database' ? translate('databasePassword') : translate('password')} rules={[{ required: true, message: authType === 'database' ? translate('enterTheDatabasePassword') : translate('enterThePassword') }]}><Input.Password autoComplete="new-password" /></Form.Item>
    {authType === 'database' ? <Form.Item name="database" label={translate('databaseNameOptional')}><Input.Password autoComplete="new-password" /></Form.Item> : null}
  </>;
}

export function CredentialManagement({ credentials, role, loading, working, request, runAction, copyText }: Props) {
  const [editor, setEditor] = useState<{ mode: EditorMode; credential?: CredentialRow } | null>(null);
  const [form] = Form.useForm<CredentialFormValues>();
  const watchedType = Form.useWatch('auth_type', form);
  const readonly = role !== 'system_admin';
  const authType = watchedType ?? editor?.credential?.auth_type ?? 'password';
  const validAuthType = (Object.keys(credentialTypeText()) as CredentialType[]).includes(authType as CredentialType) ? authType as CredentialType : 'password';

  function openEditor(mode: EditorMode, credential?: CredentialRow) {
    form.resetFields();
    if (mode === 'create') form.setFieldsValue({ auth_type: 'password', username: '' });
    if (credential) form.setFieldsValue({ name: credential.name, username: credential.username, auth_type: credential.auth_type as CredentialType });
    setEditor({ mode, credential });
  }

  async function submit(values: CredentialFormValues) {
    if (!editor) return;
    if (editor.mode !== 'create' && !editor.credential) return;
    const type = validAuthType;
    const credentialId = editor.credential?.credential_id;
    let result: unknown;
    if (editor.mode === 'create') {
      result = await runAction(translate('credentialCreated'), () => request('/api/credentials', jsonRequest('POST', {
        name: values.name,
        username: values.username ?? '',
        auth_type: type,
        secret: secretFor(values, type),
      })));
    } else if (editor.mode === 'rotate' && credentialId) {
      result = await runAction(translate('credentialRotated'), () => request(`/api/credentials/${credentialId}`, jsonRequest('PATCH', {
        secret: secretFor(values, type),
      })));
    } else if (credentialId) {
      result = await runAction(translate('credentialUpdated'), () => request(`/api/credentials/${credentialId}`, jsonRequest('PATCH', {
        name: values.name,
        username: values.username ?? '',
      })));
    }
    if (result !== null) setEditor(null);
  }

  return (
    <section className="credential-management" aria-label={translate('credentials')}>
      <div className="credential-toolbar">
        <div>
          <Typography.Title level={4}>{translate('credentials')}</Typography.Title>
          <Typography.Text type="secondary">{translate('secretsAreSentOnlyWhenSavingLists')}</Typography.Text>
        </div>
        {!readonly ? <Button type="primary" icon={<Plus size={16} />} onClick={() => openEditor('create')}>{translate('addCredential')}</Button> : null}
      </div>
      <div className="credential-table-pane">
        <Table
          rowKey="credential_id"
          size="small"
          loading={loading}
          pagination={{ size: 'small', pageSize: 20, showSizeChanger: false, showTotal: (total) => translate('totalCredentials', { v0: total }) }}
          scroll={{ x: 1180 }}
          locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={translate('noCredentials')} /> }}
          dataSource={credentials}
          columns={[
            { title: translate('name'), dataIndex: 'name', width: 156 },
            { title: translate('username'), dataIndex: 'username', width: 130, render: (value: string) => value || '-' },
            { title: translate('typeLabel'), dataIndex: 'auth_type', width: 118, render: (value: CredentialType) => credentialTypeText()[value] ?? value },
            { title: translate('status'), dataIndex: 'is_active', width: 94, render: (value: boolean) => <Tag color={value ? 'green' : 'default'}>{value ? translate('enabled') : translate('disabled')}</Tag> },
            { title: translate('configuration'), dataIndex: 'is_configured', width: 126, render: (value: boolean) => value ? <Tag color="blue">********</Tag> : <Tag>{translate('notConfigured')}</Tag> },
            { title: translate('bindings'), dataIndex: 'binding_count', width: 76, render: (value: number) => translate('countWithUnit', { v0: value ?? 0 }) },
            { title: translate('created'), dataIndex: 'created_at', width: 168, render: formatTime },
            { title: translate('updated'), dataIndex: 'updated_at', width: 168, render: formatTime },
            {
              title: translate('actions'), fixed: 'right', width: readonly ? 52 : 208,
              render: (_, row: CredentialRow) => <Space size={2}>
                <Tooltip title={translate('copyCredentialId')}><Button type="text" size="small" icon={<ClipboardCopy size={15} />} onClick={() => void copyText(row.credential_id, translate('credentialId'))} /></Tooltip>
                {!readonly ? <Tooltip title={translate('editSecurityDetails')}><Button type="text" size="small" icon={<Pencil size={15} />} onClick={() => openEditor('edit', row)} /></Tooltip> : null}
                {!readonly ? <Tooltip title={translate('rotateSecret')}><Button type="text" size="small" icon={<RefreshCw size={15} />} onClick={() => openEditor('rotate', row)} /></Tooltip> : null}
                {!readonly ? <Popconfirm title={row.is_active ? translate('disableThisCredential') : translate('enableThisCredential')} description={row.is_active ? translate('disablingPreventsNewBindingsAndBlocksExisting') : translate('enablingAllowsYouToBindTheCredential')} okText={row.is_active ? translate('disable') : translate('enabled')} cancelText={translate('cancel')} onConfirm={() => void runAction(row.is_active ? translate('credentialDisabled') : translate('credentialEnabled'), () => request(`/api/credentials/${row.credential_id}`, jsonRequest('PATCH', { is_active: !row.is_active })))}><Tooltip title={row.is_active ? translate('disableCredential') : translate('enableCredential')}><Button type="text" size="small" icon={<KeyRound size={15} />} /></Tooltip></Popconfirm> : null}
                {!readonly ? <Popconfirm title={translate('deleteThisCredential')} description={row.binding_count ? translate('thisCredentialIsBoundToAssetsRemove') : translate('deletionIsPermanent')} okText={translate('delete')} cancelText={translate('cancel')} okButtonProps={{ danger: true }} onConfirm={() => void runAction(translate('credentialDeleted'), () => request(`/api/credentials/${row.credential_id}`, jsonRequest('DELETE')))}><Tooltip title={translate('deleteCredential')}><Button type="text" danger size="small" icon={<Trash2 size={15} />} /></Tooltip></Popconfirm> : null}
              </Space>,
            },
          ]}
        />
      </div>
      <Modal
        title={editor?.mode === 'create' ? translate('addCredential') : editor?.mode === 'rotate' ? translate('rotateSecretLabel', { v0: editor.credential?.name ?? '' }) : translate('editCredential', { v0: editor?.credential?.name ?? '' })}
        open={Boolean(editor)}
        confirmLoading={working}
        okText={editor?.mode === 'rotate' ? translate('confirmRotation') : translate('save')}
        cancelText={translate('cancel')}
        onCancel={() => setEditor(null)}
        onOk={() => form.submit()}
      >
        <Form form={form} layout="vertical" requiredMark={false} onFinish={submit}>
          {editor?.mode !== 'rotate' ? <>
            <Form.Item name="name" label={translate('credentialName')} rules={[{ required: true, message: translate('enterACredentialName') }]}><Input /></Form.Item>
            <Form.Item name="username" label={translate('username')}><Input autoComplete="username" /></Form.Item>
          </> : <Typography.Paragraph type="secondary">{translate('enterOnlyTheNewSecretPreviousValues')}</Typography.Paragraph>}
          <Form.Item name="auth_type" label={translate('credentialType')} rules={[{ required: true, message: translate('selectACredentialType') }]}>
            <Select disabled={editor?.mode !== 'create'} options={(Object.entries(credentialTypeText()) as Array<[CredentialType, string]>).map(([value, label]) => ({ value, label }))} />
          </Form.Item>
          {editor?.mode === 'edit' ? <Typography.Text type="secondary">{translate('theSecretWillRemainUnchangedUseRotate')}</Typography.Text> : <SecretFields authType={validAuthType} />}
        </Form>
      </Modal>
    </section>
  );
}
