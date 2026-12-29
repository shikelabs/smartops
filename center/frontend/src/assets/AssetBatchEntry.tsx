import { translate } from '../i18n';
import { Button, Form, Input, InputNumber, Space, Tooltip, Typography } from 'antd';
import { Plus, Trash2 } from 'lucide-react';

type ApiRequest = <T>(url: string, options?: RequestInit) => Promise<T>;

type BatchItem = {
  hostname: string;
  ip: string;
  login_port: number;
  username: string;
  password: string;
};

type BatchCreateResult = {
  batch_id: string;
  asset_ids: string[];
  discovery_job_ids: string[];
};

type Props = {
  working: boolean;
  request: ApiRequest;
  runAction: (successMessage: string, action: () => Promise<unknown>, refresh?: boolean) => Promise<unknown>;
  onCreated: () => Promise<void>;
  onClose: () => void;
};

function jsonRequest(body: unknown): RequestInit {
  return {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  };
}

export function AssetBatchEntry({ working, request, runAction, onCreated, onClose }: Props) {
  const [form] = Form.useForm<{ items: BatchItem[] }>();
  const items = Form.useWatch('items', form) ?? [];

  return (
    <Form
      form={form}
      layout="vertical"
      initialValues={{ items: [{ login_port: 22 }] }}
      onFinish={async (values) => {
        const result = await runAction(
          translate('savedAssetsCheckingSignInMethods', { v0: values.items.length }),
          () => request<BatchCreateResult>('/api/assets/batch', jsonRequest(values)),
          false,
        );
        if (result === null) return;
        form.resetFields();
        onClose();
        void onCreated();
      }}
    >
      <div className="asset-batch-heading" aria-hidden="true">
        <span>{translate('assetName')}</span>
        <span>{translate('ipAddress')}</span>
        <span>{translate('signInPort')}</span>
        <span>{translate('signInAccount')}</span>
        <span>{translate('signInPassword')}</span>
        <span>{translate('actions')}</span>
      </div>
      <Form.List name="items">
        {(fields, { add, remove }) => (
          <div className="asset-batch-list">
            {fields.map((field, index) => (
              <div className="asset-batch-row" key={field.key}>
                <Form.Item
                  {...field}
                  name={[field.name, 'hostname']}
                  rules={[{ required: true, whitespace: true, message: translate('enterTheAssetName') }]}
                >
                  <Input aria-label={translate('assetNameRow', { v0: index + 1 })} placeholder={translate('exampleProductionAppServer')} autoComplete="off" />
                </Form.Item>
                <Form.Item
                  {...field}
                  name={[field.name, 'ip']}
                  rules={[{ required: true, whitespace: true, message: translate('enterTheIpAddress') }]}
                >
                  <Input aria-label={translate('ipAddressRow', { v0: index + 1 })} placeholder={translate('example192168110')} inputMode="decimal" autoComplete="off" />
                </Form.Item>
                <Form.Item
                  {...field}
                  name={[field.name, 'login_port']}
                  rules={[{ required: true, message: translate('enterTheSignInPort') }]}
                >
                  <InputNumber
                    aria-label={translate('signInPortRow', { v0: index + 1 })}
                    min={1}
                    max={65535}
                    precision={0}
                    placeholder="22"
                    className="asset-number-input"
                  />
                </Form.Item>
                <Form.Item
                  {...field}
                  name={[field.name, 'username']}
                  rules={[{ required: true, whitespace: true, message: translate('enterTheSignInAccount') }]}
                >
                  <Input aria-label={translate('signInAccountRow', { v0: index + 1 })} placeholder={translate('exampleRoot')} autoComplete="off" />
                </Form.Item>
                <Form.Item
                  {...field}
                  name={[field.name, 'password']}
                  rules={[{ required: true, message: translate('enterTheSignInPassword') }]}
                >
                  <Input.Password aria-label={translate('signInPasswordRow', { v0: index + 1 })} placeholder={translate('signInPassword')} autoComplete="new-password" />
                </Form.Item>
                <div className="asset-batch-remove">
                  <Tooltip title={translate('removeRow')}>
                    <Button
                      type="text"
                      danger
                      icon={<Trash2 size={16} />}
                      disabled={fields.length === 1}
                      onClick={() => remove(field.name)}
                    />
                  </Tooltip>
                </div>
              </div>
            ))}
            <Button icon={<Plus size={16} />} onClick={() => add({ login_port: 22 })} disabled={fields.length >= 500}>{translate('addRow')}</Button>
          </div>
        )}
      </Form.List>
      <div className="asset-batch-footer">
        <Typography.Text type="secondary">{translate('total')} {items.length} {translate('assetUnit')}</Typography.Text>
        <Space>
          <Button onClick={onClose}>{translate('cancel')}</Button>
          <Button type="primary" htmlType="submit" loading={working}>{translate('saveAndDetect')}</Button>
        </Space>
      </div>
    </Form>
  );
}
