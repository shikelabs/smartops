import { translate } from '../i18n';
import { useState } from 'react';
import { Alert, Button, Descriptions, Space, Tabs, Tag, Typography } from 'antd';
import { RefreshCcw, ShieldCheck } from 'lucide-react';
import { AgentRuntimeStatus } from './AgentRuntimeStatus';
import { RiskPolicySettings } from './RiskPolicySettings';

type ApiRequest = <T>(url: string, options?: RequestInit) => Promise<T>;

export type AIConfigStatus = {
  configured: boolean;
  status: string;
  provider: string;
  provider_label: string;
  credential_policy: string;
  customer_visible_secret: boolean;
  model_alias: string;
  message: string;
  test_result?: string;
};

type Props = {
  config: AIConfigStatus | null;
  role: 'system_admin' | 'operations_user';
  roleLabel: string;
  working: boolean;
  request: ApiRequest;
  runAction: (successMessage: string, action: () => Promise<unknown>, refresh?: boolean) => Promise<unknown>;
};

function postBody(body: unknown): RequestInit {
  return { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
}

export function SystemSettings({ config, role, roleLabel, working, request, runAction }: Props) {
  const [testResult, setTestResult] = useState<AIConfigStatus | null>(null);
  const canManage = role === 'system_admin';
  const current = testResult ?? config;

  async function testManagedAI() {
    const result = await runAction(
      translate('managedAiServiceCheckCompleted'),
      () => request<AIConfigStatus>('/api/ai/test', postBody({})),
      false,
    );
    if (result) setTestResult(result as AIConfigStatus);
  }

  const baseSettings = (
    <section className="system-settings" aria-label={translate('general')}>
      <div className="settings-section">
        <div className="settings-heading">
          <div>
            <Typography.Title level={5}>{translate('centerInformation')}</Typography.Title>
            <Typography.Text type="secondary">{translate('dedicatedWardfinchCenterForThisCustomer')}</Typography.Text>
          </div>
          <Tag color="green" icon={<ShieldCheck size={13} />}>{roleLabel}</Tag>
        </div>
        <Descriptions bordered size="small" column={{ xs: 1, sm: 2 }}>
          <Descriptions.Item label={translate('product')}>{translate('wardfinchCenter')}</Descriptions.Item>
          <Descriptions.Item label={translate('deploymentMode')}>{translate('dedicatedCustomerInstallation')}</Descriptions.Item>
          <Descriptions.Item label={translate('currentPermissions')}>{roleLabel}</Descriptions.Item>
          <Descriptions.Item label={translate('approvalControls')}>{translate('r1PlaybookAndHumanApproval')}</Descriptions.Item>
        </Descriptions>
      </div>

      <div className="settings-section">
        <div className="settings-heading">
          <div>
            <Typography.Title level={5}>{translate('managedAi')}</Typography.Title>
            <Typography.Text type="secondary">{translate('wardfinchCloudManagesModelAndProviderCredentials')}</Typography.Text>
          </div>
          {canManage ? <Button icon={<RefreshCcw size={16} />} loading={working} onClick={() => void testManagedAI()}>{translate('checkService')}</Button> : null}
        </div>
        <Alert
          type={current?.configured ? 'success' : 'warning'}
          showIcon
          message={!current ? translate('checkingManagedAiAvailability') : current.configured
            ? translate('managedReady') : translate('managedUnavailable')}
        />
        <Descriptions className="system-settings-details" bordered size="small" column={1}>
          <Descriptions.Item label={translate('serviceStatus')}>{current?.configured ? translate('available') : translate('activationPending')}</Descriptions.Item>
          <Descriptions.Item label={translate('provider')}>{current?.provider === 'smartops_managed' ? translate('wardfinchManagedAi') : current?.provider_label ?? '—'}</Descriptions.Item>
          <Descriptions.Item label={translate('modelService')}>{current?.provider === 'smartops_managed'
            ? current.configured ? translate('managedModel') : translate('activationPending') : current?.model_alias ?? '—'}</Descriptions.Item>
          <Descriptions.Item label={translate('credentialVisibility')}>{current?.customer_visible_secret ? translate('needsReview') : translate('hiddenFromCenter')}</Descriptions.Item>
        </Descriptions>
      </div>

      <div className="settings-section">
        <div className="settings-heading">
          <div>
            <Typography.Title level={5}>{translate('safetyControls')}</Typography.Title>
            <Typography.Text type="secondary">{translate('providerKeysRemainInCloudAndAre')}</Typography.Text>
          </div>
        </div>
        <Space direction="vertical" size={10}>
          <Typography.Text>{translate('incidentAnalysisUsesTheManagedChannelTied')}</Typography.Text>
          <Typography.Text>{translate('sensitiveOperationsRequireAnApprovedPlaybookAnd')}</Typography.Text>
          <Typography.Text>{translate('centerSupportsAdministratorAndOperatorAccounts')}</Typography.Text>
        </Space>
      </div>
    </section>
  );

  return (
    <Tabs
      className="system-settings-tabs"
      defaultActiveKey="base"
      items={[
        { key: 'base', label: translate('general'), children: baseSettings },
        ...(canManage ? [{ key: 'agents', label: translate('agentRuntime'), children: <AgentRuntimeStatus request={request} /> }] : []),
        { key: 'risk', label: translate('riskPolicy'), children: <RiskPolicySettings working={working} request={request} runAction={runAction} /> },
      ]}
    />
  );
}
