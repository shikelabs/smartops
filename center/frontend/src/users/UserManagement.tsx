import { translate } from '../i18n';
import { useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Form,
  Input,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
  Typography,
} from 'antd';
import { KeyRound, Pencil, Plus, RefreshCcw, Trash2 } from 'lucide-react';
import { formatChinaTime } from '../time';

type ApiRequest = <T>(url: string, options?: RequestInit) => Promise<T>;
type UserRole = 'system_admin' | 'operations_user';

type UserRow = {
  id: number;
  username: string;
  role: UserRole;
  role_label: string;
  is_active: boolean;
  is_builtin: boolean;
  is_current: boolean;
  created_at: string;
};

type CreateValues = { username: string; password: string; confirm_password: string; role: UserRole };
type EditValues = { role: UserRole; is_active: boolean };
type ResetValues = { password: string; confirm_password: string };

type Props = {
  role: UserRole;
  working: boolean;
  request: ApiRequest;
  runAction: (successMessage: string, action: () => Promise<unknown>, refresh?: boolean) => Promise<unknown>;
};

const roleOptions = () => ([
  { value: 'system_admin', label: translate('administrator') },
  { value: 'operations_user', label: translate('operator') },
]);

function jsonRequest(method: 'POST' | 'PATCH', body: unknown): RequestInit {
  return { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
}

function passwordConfirmation(field: string) {
  return ({ getFieldValue }: { getFieldValue: (name: string) => unknown }) => ({
    validator(_: unknown, value: string) {
      if (!value || getFieldValue(field) === value) return Promise.resolve();
      return Promise.reject(new Error(translate('passwordsDoNotMatch')));
    },
  });
}

export function UserManagement({ role, working, request, runAction }: Props) {
  const [users, setUsers] = useState<UserRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [dialog, setDialog] = useState<'create' | 'edit' | 'reset' | null>(null);
  const [selected, setSelected] = useState<UserRow | null>(null);
  const [createForm] = Form.useForm<CreateValues>();
  const [editForm] = Form.useForm<EditValues>();
  const [resetForm] = Form.useForm<ResetValues>();
  const canManage = role === 'system_admin';

  async function load() {
    setLoading(true);
    try {
      const response = await request<{ items: UserRow[] }>('/api/users');
      setUsers(response.items);
      setLoadError(null);
    } catch (error) {
      setLoadError(error instanceof Error ? error.message : translate('couldNotLoadUsers'));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  function openEdit(user: UserRow) {
    setSelected(user);
    editForm.setFieldsValue({ role: user.role, is_active: user.is_active });
    setDialog('edit');
  }

  function openReset(user: UserRow) {
    setSelected(user);
    resetForm.resetFields();
    setDialog('reset');
  }

  async function createUser(values: CreateValues) {
    const result = await runAction(
      translate('userCreated'),
      () => request<UserRow>('/api/users', jsonRequest('POST', {
        username: values.username,
        password: values.password,
        role: values.role,
      })),
      false,
    );
    if (!result) return;
    setDialog(null);
    createForm.resetFields();
    void load();
  }

  async function updateUser(values: EditValues) {
    if (!selected) return;
    const result = await runAction(
      translate('userUpdated'),
      () => request<UserRow>(`/api/users/${selected.id}`, jsonRequest('PATCH', values)),
      false,
    );
    if (!result) return;
    setDialog(null);
    void load();
  }

  async function resetPassword(values: ResetValues) {
    if (!selected) return;
    const result = await runAction(
      translate('passwordResetExistingSessionsHaveBeenSigned'),
      () => request<UserRow>(`/api/users/${selected.id}/reset-password`, jsonRequest('POST', { password: values.password })),
      false,
    );
    if (!result) return;
    setDialog(null);
    resetForm.resetFields();
    void load();
  }

  async function deleteUser(user: UserRow) {
    const result = await runAction(
      translate('userDeleted'),
      () => request(`/api/users/${user.id}`, { method: 'DELETE' }),
      false,
    );
    if (result !== null) void load();
  }

  return (
    <section className="feature-page user-management-page">
      <div className="page-heading">
        <div>
          <Typography.Title level={3}>{translate('users')}</Typography.Title>
          <Typography.Paragraph type="secondary">{translate('manageCenterAccountsRolesAndAccessPasswords')}</Typography.Paragraph>
        </div>
        <Space wrap>
          <Button icon={<RefreshCcw size={16} />} loading={loading} onClick={() => void load()}>{translate('refresh')}</Button>
          {canManage ? <Button type="primary" icon={<Plus size={16} />} onClick={() => setDialog('create')}>{translate('addUser')}</Button> : null}
        </Space>
      </div>

      {!canManage ? <Alert type="info" showIcon message={translate('onlyAdministratorsCanManageUsers')} /> : null}
      {loadError ? <Alert type="warning" showIcon message={loadError} /> : null}

      <Table<UserRow>
        rowKey="id"
        size="middle"
        loading={loading}
        dataSource={users}
        pagination={{ pageSize: 10, showSizeChanger: false }}
        columns={[
          {
            title: translate('username'),
            dataIndex: 'username',
            render: (value: string, user) => (
              <Space size={6} wrap>
                <Typography.Text strong>{value}</Typography.Text>
                {user.is_current ? <Tag color="blue">{translate('currentAccount')}</Tag> : null}
                {user.is_builtin ? <Tag>{translate('initialAccount')}</Tag> : null}
              </Space>
            ),
          },
          { title: translate('roleLabel'), dataIndex: 'role_label', render: (value: string, user) => <Tag color={user.role === 'system_admin' ? 'green' : 'gold'}>{value}</Tag> },
          { title: translate('status'), dataIndex: 'is_active', render: (active: boolean) => <Tag color={active ? 'green' : 'default'}>{active ? translate('enabledLabel') : translate('disabled')}</Tag> },
          { title: translate('created'), dataIndex: 'created_at', render: formatChinaTime },
          {
            title: translate('actions'),
            key: 'actions',
            width: 260,
            render: (_, user) => canManage ? (
              <Space size={4} wrap>
                <Tooltip title={user.is_current ? translate('youCannotChangeYourOwnRoleOr') : translate('changeRoleAndAccess')}>
                  <Button type="text" icon={<Pencil size={15} />} disabled={user.is_current} onClick={() => openEdit(user)}>{translate('edit')}</Button>
                </Tooltip>
                <Button type="text" icon={<KeyRound size={15} />} onClick={() => openReset(user)}>{translate('resetPassword')}</Button>
                <Popconfirm
                  title={translate('deleteUser')}
                  description={translate('thisPermanentlyDeletesTheAccountAndPrevents')}
                  okText={translate('delete')}
                  cancelText={translate('cancel')}
                  okButtonProps={{ danger: true }}
                  disabled={user.is_current || user.is_builtin}
                  onConfirm={() => void deleteUser(user)}
                >
                  <Tooltip title={user.is_builtin ? translate('theInitialAccountCannotBeDeleted') : user.is_current ? translate('youCannotDeleteYourOwnAccount') : translate('deleteUser')}>
                    <Button type="text" danger icon={<Trash2 size={15} />} disabled={user.is_current || user.is_builtin}>{translate('deleteUser')}</Button>
                  </Tooltip>
                </Popconfirm>
              </Space>
            ) : '-',
          },
        ]}
      />

      <Modal title={translate('addUser')} open={dialog === 'create'} confirmLoading={working} okText={translate('createLabel')} cancelText={translate('cancel')} onCancel={() => setDialog(null)} onOk={() => createForm.submit()}>
        <Form form={createForm} layout="vertical" onFinish={createUser} initialValues={{ role: 'operations_user' }}>
          <Form.Item name="username" label={translate('username')} rules={[{ required: true, message: translate('enterAUsername') }, { min: 3, message: translate('useAtLeast3Characters') }, { pattern: /^[A-Za-z0-9._-]+$/, message: translate('useLettersNumbersPeriodsUnderscoresAndHyphens') }]}><Input autoComplete="off" /></Form.Item>
          <Form.Item name="role" label={translate('roleLabel')} rules={[{ required: true }]}><Select options={roleOptions()} /></Form.Item>
          <Form.Item name="password" label={translate('initialPassword')} rules={[{ required: true, message: translate('enterTheInitialPassword') }, { min: 8, message: translate('useAtLeast8Characters') }]}><Input.Password autoComplete="new-password" /></Form.Item>
          <Form.Item name="confirm_password" label={translate('confirmPassword')} dependencies={['password']} rules={[{ required: true, message: translate('enterThePasswordAgain') }, passwordConfirmation('password')]}><Input.Password autoComplete="new-password" /></Form.Item>
        </Form>
      </Modal>

      <Modal title={translate('editUser', { v0: selected?.username ?? '' })} open={dialog === 'edit'} confirmLoading={working} okText={translate('save')} cancelText={translate('cancel')} onCancel={() => setDialog(null)} onOk={() => editForm.submit()}>
        <Form form={editForm} layout="vertical" onFinish={updateUser}>
          <Form.Item name="role" label={translate('roleLabel')} rules={[{ required: true }]}><Select options={roleOptions()} /></Form.Item>
          <Form.Item name="is_active" label={translate('accountStatus')} valuePropName="checked"><Switch checkedChildren={translate('enabled')} unCheckedChildren={translate('disable')} /></Form.Item>
        </Form>
      </Modal>

      <Modal title={translate('resetPasswordLabel', { v0: selected?.username ?? '' })} open={dialog === 'reset'} confirmLoading={working} okText={translate('resetPassword')} cancelText={translate('cancel')} onCancel={() => setDialog(null)} onOk={() => resetForm.submit()}>
        <Alert className="form-alert" type="warning" showIcon message={translate('resettingThePasswordImmediatelySignsTheUser')} />
        <Form form={resetForm} layout="vertical" onFinish={resetPassword}>
          <Form.Item name="password" label={translate('newPassword')} rules={[{ required: true, message: translate('enterTheNewPassword') }, { min: 8, message: translate('useAtLeast8Characters') }]}><Input.Password autoComplete="new-password" /></Form.Item>
          <Form.Item name="confirm_password" label={translate('confirmNewPassword')} dependencies={['password']} rules={[{ required: true, message: translate('enterTheNewPasswordAgain') }, passwordConfirmation('password')]}><Input.Password autoComplete="new-password" /></Form.Item>
        </Form>
      </Modal>
    </section>
  );
}
