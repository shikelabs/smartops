import { languageOptions, type Locale, translate } from '../i18n';
import React from 'react';
import { Alert, Button, Card, Select, Space, Table, Tag, Typography } from 'antd';
import { Plus } from 'lucide-react';

type Connection = { connection_id: string; platform: 'qq' | 'wechat'; name: string; enabled: boolean; status: string; has_credentials: boolean; last_error?: string | null };
type Binding = { binding_id: string; username?: string | null; role?: string | null; external_user_id?: string | null; status: string; last_seen_at?: string | null };
type Channel = { locale?: Locale; channel_id: string; channel_type: string; enabled: boolean; has_signing_secret: boolean };

type Props = {
  connections: Connection[];
  bindings: Binding[];
  channels: Channel[];
  loading: boolean;
  working: boolean;
  canManage: boolean;
  request: (url: string, init?: RequestInit) => Promise<unknown>;
  runAction: (message: string, action: () => Promise<unknown>) => Promise<unknown>;
  setModal: (key: 'im' | 'directIm' | 'directBinding') => void;
  setDetail: (detail: { title: string; content: React.ReactNode }) => void;
  formatTime: (value?: string | null) => string;
};

const postBody = (body: unknown): RequestInit => ({ method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

export function MessageIntegration({ connections, bindings, channels, loading, working, canManage, request, runAction, setModal, setDetail, formatTime }: Props) {
  const examples = ['查看异常', '分析 inc_xxx', '给出修改建议 inc_xxx', '执行 nginx_config_test inc_xxx', '批准 apr_xxx', '拒绝 apr_xxx'];
  return <>
    <div className="page-actions"><Space wrap>
      <Alert type="info" showIcon message={translate('qqAndWechatUseIndividualChatBindings')} />
      {canManage ? <Button type="primary" icon={<Plus size={16} />} onClick={() => setModal('directIm')}>{translate('addAQqOrWechatChat')}</Button> : null}
      {canManage ? <Button onClick={() => setModal('directBinding')}>{translate('generatePairingCode')}</Button> : null}
      {canManage ? <Button onClick={() => setModal('im')}>{translate('addNotificationChannel')}</Button> : null}
    </Space></div>
    <section className="single-panel"><Card title={translate('qqAndWechatChats')} size="small" loading={loading}>
      <Table rowKey="connection_id" size="small" pagination={false} dataSource={connections} columns={[
        { title: translate('connectionName'), dataIndex: 'name' },
        { title: translate('platform'), dataIndex: 'platform', render: (value: string) => value === 'qq' ? 'QQ' : translate('wechatIlinkBeta') },
        { title: translate('credential'), dataIndex: 'has_credentials', render: (value: boolean) => <Tag color={value ? 'green' : 'default'}>{value ? translate('configured') : translate('setupPending')}</Tag> },
        { title: translate('status'), dataIndex: 'status', render: (value: string) => <Tag color={value === 'connected' ? 'green' : value === 'error' ? 'red' : 'gold'}>{value === 'awaiting_qr_scan' ? translate('awaitingScan') : value}</Tag> },
        { title: translate('error'), dataIndex: 'last_error', render: (value: string | null) => value || '-' },
        { title: translate('actions'), render: (_: unknown, row: Connection) => canManage ? <Space size={6}>
          {row.platform === 'wechat' ? <Button size="small" loading={working} onClick={() => runAction(translate('wechatQrCodeGenerated'), () => request(`/api/im/direct-connections/${row.connection_id}/wechat/qr`, postBody({}))).then((result) => setDetail({ title: translate('connectWechatByQrCode'), content: <Typography.Paragraph copyable>{translate('scanThisQrCodeInWechat')}{String((result as { qrcode_url?: string; qrcode?: string }).qrcode_url || (result as { qrcode?: string }).qrcode || '')}</Typography.Paragraph> }))}>{translate('startPairing')}</Button> : null}
          {row.platform === 'wechat' ? <Button size="small" loading={working} onClick={() => runAction(translate('wechatConnectionRefreshed'), () => request(`/api/im/direct-connections/${row.connection_id}/wechat/qr/poll`, postBody({})))}>{translate('checkScan')}</Button> : null}
          <Button size="small" danger loading={working} onClick={() => runAction(translate('chatConnectionDisabled'), () => request(`/api/im/direct-connections/${row.connection_id}`, { method: 'DELETE' }))}>{translate('delete')}</Button>
        </Space> : '-'},
      ]} />
    </Card></section>
    <section className="single-panel"><Card title={translate('linkedUsers')} size="small" loading={loading}>
      <Table rowKey="binding_id" size="small" pagination={false} dataSource={bindings} columns={[
        { title: translate('user'), dataIndex: 'username' }, { title: translate('role'), dataIndex: 'role', render: (value: string) => value === 'system_admin' ? translate('administrator') : translate('operator') },
        { title: translate('externalAccount'), dataIndex: 'external_user_id', render: (value: string | null) => value || translate('waitingForPairing') },
        { title: translate('status'), dataIndex: 'status', render: (value: string) => <Tag color={value === 'active' ? 'green' : 'gold'}>{value === 'active' ? translate('linked') : translate('pending')}</Tag> }, { title: translate('lastMessage'), dataIndex: 'last_seen_at', render: formatTime },
      ]} />
    </Card></section>
    <section className="im-guide-grid"><Card title={translate('availableCommands')} size="small" loading={loading}><Space direction="vertical" size={10} className="full-width"><Typography.Text>{translate('directChatsAcceptOnlyControlledWardfinchCommands')} <Typography.Text code>/api/im/commands</Typography.Text>。</Typography.Text><Alert type="warning" showIcon message={translate('executionCommandsRequireApprovalOperatorsCannotApprove')} /></Space></Card><Card title={translate('commonCommands')} size="small" loading={loading}><div className="command-list">{examples.map((item) => <Tag key={item}>{item}</Tag>)}</div></Card></section>
    <section className="single-panel"><Card title={translate('notificationChannels')} size="small" loading={loading}><Table rowKey="channel_id" size="small" pagination={false} dataSource={channels} scroll={{ x: 720 }} columns={[
      { title: translate('channelId'), dataIndex: 'channel_id' }, { title: translate('connectionType'), dataIndex: 'channel_type' }, { title: translate('signingSecret'), dataIndex: 'has_signing_secret', render: (value: boolean) => <Tag color={value ? 'green' : 'default'}>{value ? translate('configured') : translate('notConfigured')}</Tag> }, { title: translate('status'), dataIndex: 'enabled', render: (value: boolean) => <Tag color={value ? 'green' : 'default'}>{value ? translate('enabledLabel') : translate('disabled')}</Tag> },
      {
        title: translate('deliveryLanguage'),
        render: (_: unknown, row: Channel) => (
          <Select
            size="small"
            style={{ width: 120 }}
            aria-label={translate('eventLanguage', { v0: row.channel_id })}
            disabled={!canManage || working}
            value={row.locale ?? 'zh-CN'}
            options={languageOptions}
            onChange={(locale: Locale) => runAction(translate('channelLanguageUpdated'), () =>
              request(`/api/im/channels/${row.channel_id}/locale`, { ...postBody({ locale }), method: 'PUT' }))}
          />
        ),
      },
      { title: translate('actions'), render: (_: unknown, row: Channel) => canManage ? <Button size="small" loading={working} onClick={() => runAction(translate('testMessageSent'), () => request(`/api/im/channels/${row.channel_id}/test`, postBody({})))}>{translate('sendTest')}</Button> : '-' },
    ]} /></Card></section>
  </>;
}
