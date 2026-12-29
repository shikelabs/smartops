import { translate } from './i18n';
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Drawer,
  Empty,
  Form,
  Input,
  Modal,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
  Typography,
} from 'antd';
import { CheckCircle2, CircleAlert, Copy, ExternalLink, KeyRound, LogIn, LogOut, Pencil, Plus, RefreshCcw, ShieldCheck, Trash2, XCircle } from 'lucide-react';

type Model = {
  model_id: string;
  provider_name: string;
  endpoint: string;
  auth_type: 'api_key' | 'chatgpt_device_code';
  adapter_type: 'openai_compatible' | 'codex_app_server';
  api_key_configured: boolean;
  upstream_model_id: string;
  reasoning_effort: string | null;
  service_tier: string | null;
  display_name: string;
  capabilities: string[];
  enabled: boolean;
  is_global_default: boolean;
  last_tested_at: string | null;
  last_test_status: string | null;
  last_test_latency_ms: number | null;
  last_test_error_category: string | null;
};

type ChatGPTAuthStatus = {
  status: 'signed_out' | 'pending' | 'authenticated' | 'failed' | 'unavailable';
  runtime_available: boolean;
  plan_type: string | null;
  restart_requires_login: boolean;
  verification_url?: string;
  user_code?: string;
};

type CodexModelOption = {
  model_id: string;
  display_name: string;
  description: string;
  is_default: boolean;
  default_reasoning_effort: string | null;
  reasoning_efforts: Array<{ value: string; label: string }>;
  default_service_tier: string | null;
  service_tiers: Array<{ value: string; label: string; description: string }>;
};

type LicenseRoute = {
  route_id: string;
  alias: string;
  workload: string;
  is_default: boolean;
};

type Route = {
  route_id: string;
  name: string;
  workload: string;
  enabled: boolean;
  target_count: number;
  targets: Array<{ model_id: string; model_name: string; provider_name: string; priority: number; available: boolean }>;
};

type ModelValues = { provider_name: string; auth_type: 'api_key' | 'chatgpt_device_code'; endpoint?: string; api_key?: string; upstream_model_id: string; reasoning_effort?: string; service_tier?: string; display_name: string; capabilities: string[]; enabled: boolean; is_global_default?: boolean };

const capabilityOptions = () => ([
  { value: 'analysis', label: translate('analysis') },
  { value: 'incident_triage', label: translate('incidentTriage') },
  { value: 'reporting', label: translate('report') },
]);

export function ModelManagement() {
  const [models, setModels] = useState<Model[]>([]);
  const [loading, setLoading] = useState(true);
  const [working, setWorking] = useState(false);
  const [testingModelId, setTestingModelId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [modelDrawer, setModelDrawer] = useState<Model | 'create' | null>(null);
  const [chatgptAuth, setChatgptAuth] = useState<ChatGPTAuthStatus | null>(null);
  const [deviceChallenge, setDeviceChallenge] = useState<ChatGPTAuthStatus | null>(null);
  const [codexModels, setCodexModels] = useState<CodexModelOption[]>([]);
  const [codexModelsLoading, setCodexModelsLoading] = useState(false);
  const [modelForm] = Form.useForm<ModelValues>();
  const authType = Form.useWatch('auth_type', modelForm) ?? 'api_key';
  const upstreamModelId = Form.useWatch('upstream_model_id', modelForm);
  const selectedCodexModel = useMemo(
    () => codexModels.find((model) => model.model_id === upstreamModelId),
    [codexModels, upstreamModelId],
  );

  const refresh = useCallback(async (options: { preserveError?: boolean } = {}) => {
    setLoading(true);
    try {
      const [modelItems, authStatus] = await Promise.all([
        fetchItems<Model>('/api/cloud/ai/models'),
        apiJson<ChatGPTAuthStatus>('/api/cloud/ai/chatgpt/status'),
      ]);
      setModels(modelItems);
      setChatgptAuth(authStatus);
      if (!options.preserveError) setError(null);
    } catch (reason) {
      setError(errorMessage(reason));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void refresh(); }, [refresh]);
  useEffect(() => {
    if (chatgptAuth?.status !== 'authenticated') {
      setCodexModels([]);
      return undefined;
    }
    let cancelled = false;
    setCodexModelsLoading(true);
    apiJson<{ items: CodexModelOption[] }>('/api/cloud/ai/chatgpt/models')
      .then((result) => { if (!cancelled) setCodexModels(result.items); })
      .catch((reason) => { if (!cancelled) setError(translate('couldNotLoadTheChatgptModelCatalog', { v0: errorMessage(reason) })); })
      .finally(() => { if (!cancelled) setCodexModelsLoading(false); });
    return () => { cancelled = true; };
  }, [chatgptAuth?.status]);
  useEffect(() => {
    if (chatgptAuth?.status !== 'pending') return undefined;
    const timer = window.setInterval(async () => {
      try {
        const next = await apiJson<ChatGPTAuthStatus>('/api/cloud/ai/chatgpt/status');
        setChatgptAuth(next);
        if (next.status === 'authenticated') {
          setDeviceChallenge(null);
          setNotice(translate('chatgptSignInCompleted'));
        }
      } catch (reason) {
        setError(errorMessage(reason));
      }
    }, 2000);
    return () => window.clearInterval(timer);
  }, [chatgptAuth?.status]);

  function openModel(value: Model | 'create') {
    setModelDrawer(value);
    modelForm.resetFields();
    if (value !== 'create') {
      modelForm.setFieldsValue({
        provider_name: value.provider_name,
        auth_type: value.auth_type,
        endpoint: value.endpoint,
        upstream_model_id: value.upstream_model_id,
        reasoning_effort: value.reasoning_effort ?? undefined,
        service_tier: value.service_tier ?? undefined,
        display_name: value.display_name,
        capabilities: value.capabilities,
        enabled: value.enabled,
        is_global_default: value.is_global_default,
      });
    } else {
      modelForm.setFieldsValue({ auth_type: 'api_key', capabilities: ['analysis'], enabled: true });
    }
  }

  function selectCodexModel(modelId: string) {
    const selected = codexModels.find((model) => model.model_id === modelId);
    modelForm.setFieldsValue({
      upstream_model_id: modelId,
      provider_name: 'OpenAI',
      display_name: selected?.display_name ?? modelId,
      reasoning_effort: selected?.default_reasoning_effort ?? undefined,
      service_tier: selected?.default_service_tier ?? undefined,
    });
  }

  async function mutate(
    successMessage: string,
    action: () => Promise<unknown>,
    options: { refreshOnFailure?: boolean } = {},
  ) {
    setWorking(true);
    setError(null);
    try {
      await action();
      setNotice(successMessage);
      await refresh();
      return true;
    } catch (reason) {
      const message = errorMessage(reason);
      if (options.refreshOnFailure) await refresh({ preserveError: true });
      setError(message);
      return false;
    } finally {
      setWorking(false);
    }
  }

  async function saveModel(values: ModelValues) {
    const isCreate = modelDrawer === 'create';
    const payload: Record<string, unknown> = {
      ...values,
      adapter_type: values.auth_type === 'chatgpt_device_code' ? 'codex_app_server' : 'openai_compatible',
    };
    if (values.auth_type === 'chatgpt_device_code') {
      delete payload.endpoint;
      delete payload.api_key;
    }
    if (!payload.api_key) delete payload.api_key;
    const saved = await mutate(isCreate ? translate('modelCreated') : translate('modelUpdated'), () => (
      isCreate
        ? apiJson('/api/cloud/ai/models', jsonRequest('POST', payload))
        : apiJson(`/api/cloud/ai/models/${(modelDrawer as Model).model_id}`, jsonRequest('PATCH', payload))
    ));
    if (saved) setModelDrawer(null);
  }

  async function startDeviceLogin() {
    setWorking(true);
    setError(null);
    try {
      const challenge = await apiJson<ChatGPTAuthStatus>('/api/cloud/ai/chatgpt/device-login', { method: 'POST' });
      setChatgptAuth(challenge);
      setDeviceChallenge(challenge);
      if (challenge.verification_url) window.open(challenge.verification_url, '_blank', 'noopener,noreferrer');
    } catch (reason) {
      setError(errorMessage(reason));
    } finally {
      setWorking(false);
    }
  }

  async function logoutDeviceLogin() {
    await mutate(translate('signedOutOfChatgpt'), async () => {
      const next = await apiJson<ChatGPTAuthStatus>('/api/cloud/ai/chatgpt/logout', { method: 'POST' });
      setChatgptAuth(next);
      setDeviceChallenge(null);
    });
  }

  function confirmDelete(id: string, name: string) {
    Modal.confirm({
      title: translate('deleteModel'),
      content: translate('deleteModelsReferencedByRoutesLicenseGrants', { v0: name }),
      okText: translate('delete'),
      okButtonProps: { danger: true },
      cancelText: translate('cancel'),
      onOk: () => mutate(translate('modelDeleted'), () => apiJson(`/api/cloud/ai/models/${id}`, { method: 'DELETE' })),
    });
  }

  async function testModel(model: Model) {
    setTestingModelId(model.model_id);
    try {
      await mutate(
        translate('modelConnectionTestCompleted'),
        () => apiJson(`/api/cloud/ai/models/${model.model_id}/test`, { method: 'POST' }),
        { refreshOnFailure: true },
      );
    } finally {
      setTestingModelId(null);
    }
  }

  return (
    <div className="model-management">
      {error ? <Alert className="top-alert" type="warning" showIcon closable message={translate('modelManagementNotice')} description={error} onClose={() => setError(null)} /> : null}
      {notice ? <Alert className="top-alert" type="success" showIcon closable message={notice} onClose={() => setNotice(null)} /> : null}
      <div className="model-page-actions">
        <Space wrap>
          <Button icon={<RefreshCcw size={16} />} loading={loading} onClick={() => void refresh()}>{translate('refresh')}</Button>
          <Button type="primary" icon={<Plus size={16} />} onClick={() => openModel('create')}>{translate('newModel')}</Button>
        </Space>
      </div>

      <section className="model-panel">
        <Alert
          className="top-alert"
          type="warning"
          showIcon
          message={translate('compatibilityTesting')}
          description={translate('useThisSignInOnlyForManaged')}
        />
        <Card title={translate('chatgptSignInDeviceCode')} size="small" extra={<ChatGPTAuthTag status={chatgptAuth?.status} />}>
          <Typography.Paragraph type="secondary">
            {translate('cloudUsesTheCodexAppServerTo')}
          </Typography.Paragraph>
          {deviceChallenge?.verification_url && deviceChallenge.user_code ? (
            <Alert
              type="info"
              showIcon
              message={translate('completeVerificationInYourBrowser')}
              description={(
                <Space direction="vertical">
                  <Typography.Text>{translate('verificationCode')}<Typography.Text code copyable>{deviceChallenge.user_code}</Typography.Text></Typography.Text>
                  <Space wrap>
                    <Button icon={<ExternalLink size={16} />} onClick={() => window.open(deviceChallenge.verification_url, '_blank', 'noopener,noreferrer')}>{translate('openVerificationPage')}</Button>
                    <Button icon={<Copy size={16} />} onClick={() => void navigator.clipboard.writeText(deviceChallenge.user_code ?? '')}>{translate('copyVerificationCode')}</Button>
                  </Space>
                </Space>
              )}
            />
          ) : null}
          <Space wrap style={{ marginTop: deviceChallenge ? 12 : 0 }}>
            {chatgptAuth?.status === 'authenticated'
              ? <Button danger icon={<LogOut size={16} />} loading={working} onClick={() => void logoutDeviceLogin()}>{translate('signOutOfChatgpt')}</Button>
              : <Button type="primary" icon={<LogIn size={16} />} loading={working} disabled={chatgptAuth?.runtime_available === false} onClick={() => void startDeviceLogin()}>{translate('startBrowserSignIn')}</Button>}
            {chatgptAuth?.plan_type ? <Typography.Text type="secondary">{translate('subscription')}{chatgptAuth.plan_type}</Typography.Text> : null}
          </Space>
        </Card>
      </section>

      <section className="model-panel">
        <Card title={translate('managedModel')} size="small" loading={loading} extra={<Typography.Text type="secondary">{translate('apiKeyAndChatgptSignInSupported')}</Typography.Text>}>
          <Table
            rowKey="model_id"
            size="small"
            pagination={false}
            scroll={{ x: 1360 }}
            dataSource={models}
            locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={translate('noManagedModels')} /> }}
            columns={[
              { title: translate('displayName'), dataIndex: 'display_name', width: 145 },
              { title: translate('providerLabel'), dataIndex: 'provider_name', width: 130 },
              { title: translate('authentication'), width: 170, render: (_, row: Model) => row.auth_type === 'chatgpt_device_code' ? translate('chatgptSignIn') : 'API Key' },
              { title: translate('endpoint'), dataIndex: 'endpoint', width: 190, ellipsis: true, render: (value: string, row: Model) => row.auth_type === 'chatgpt_device_code' ? '-' : value },
              { title: translate('providerModelId'), dataIndex: 'upstream_model_id', width: 170, ellipsis: true },
              { title: translate('reasoningEffort'), width: 112, render: (_, row: Model) => row.auth_type === 'chatgpt_device_code' ? reasoningEffortLabel(row.reasoning_effort) : '-' },
              { title: translate('speedTier'), width: 112, render: (_, row: Model) => row.auth_type === 'chatgpt_device_code' ? serviceTierLabel(row.service_tier) : '-' },
              { title: translate('capabilities'), width: 190, render: (_, row: Model) => <Space size={4} wrap>{row.capabilities.length ? row.capabilities.map((capability) => <Tag key={capability}>{capabilityLabel(capability)}</Tag>) : '-'}</Space> },
              { title: translate('status'), width: 154, render: (_, row: Model) => <Space size={4} wrap><Tag color={row.enabled ? 'green' : 'default'}>{row.enabled ? translate('enabled') : translate('disable')}</Tag>{row.is_global_default ? <Tag color="gold">{translate('globalDefault')}</Tag> : null}</Space> },
              { title: translate('healthy'), width: 186, render: (_, row: Model) => <HealthSummary status={row.last_test_status} latency={row.last_test_latency_ms} errorCategory={row.last_test_error_category} /> },
              {
                title: translate('actions'), fixed: 'right', width: 142,
                render: (_, row: Model) => (
                  <Space size={2}>
                    <Tooltip title={translate('testModelConnection')}><Button aria-label={translate('testModelConnection')} size="small" type="text" icon={<ShieldCheck size={16} />} loading={testingModelId === row.model_id} disabled={!row.enabled || (working && testingModelId !== row.model_id)} onClick={() => void testModel(row)} /></Tooltip>
                    <Tooltip title={translate('editModel')}><Button aria-label={translate('editModel')} size="small" type="text" icon={<Pencil size={16} />} onClick={() => openModel(row)} /></Tooltip>
                    <Tooltip title={translate('deleteModel')}><Button aria-label={translate('deleteModel')} size="small" type="text" danger icon={<Trash2 size={16} />} onClick={() => confirmDelete(row.model_id, row.display_name)} /></Tooltip>
                  </Space>
                ),
              },
            ]}
          />
        </Card>
      </section>

      <Drawer
        title={modelDrawer === 'create' ? translate('newManagedModel') : translate('editManagedModel')}
        width={460}
        open={Boolean(modelDrawer)}
        onClose={() => setModelDrawer(null)}
        extra={<Button type="primary" loading={working} onClick={() => modelForm.submit()}>{translate('save')}</Button>}
      >
        <Form form={modelForm} layout="vertical" preserve={false} onFinish={(values) => void saveModel(values)}>
          <Form.Item name="auth_type" label={translate('authentication')} rules={[{ required: true }]}>
            <Select
              disabled={modelDrawer !== 'create'}
              options={[
                { value: 'api_key', label: 'API Key' },
                { value: 'chatgpt_device_code', label: translate('chatgptSignInDeviceCode') },
              ]}
            />
          </Form.Item>
          <Form.Item name="provider_name" label={translate('modelProvider')} rules={[{ required: true, message: translate('enterAProviderName') }]}><Input placeholder={translate('exampleOpenaiCompatibleGateway')} /></Form.Item>
          {authType === 'api_key' ? <>
            <Form.Item name="endpoint" label={translate('baseUrl')} rules={[{ required: true, type: 'url', message: translate('enterAValidHttpOrHttpsUrl') }]}><Input placeholder="https://api.example.com/v1" /></Form.Item>
            <Form.Item name="api_key" label={modelDrawer === 'create' ? 'API Key' : translate('rotateApiKey')} rules={modelDrawer === 'create' ? [{ required: true, message: translate('enterTheApiKey') }] : undefined} extra={modelDrawer === 'create' ? translate('theKeyIsEncryptedAndStoredOnly') : translate('leaveBlankToKeepTheCurrentKey')}><Input.Password autoComplete="new-password" prefix={<KeyRound size={16} />} /></Form.Item>
            <Form.Item name="upstream_model_id" label={translate('providerModelId')} rules={[{ required: true, message: translate('enterTheProviderModelId') }]}><Input placeholder={translate('exampleGpt41Mini')} /></Form.Item>
          </> : <>
            <Alert type="info" showIcon message={translate('thisModelUsesTheChatgptSessionAbove')} style={{ marginBottom: 16 }} />
            <Form.Item name="upstream_model_id" label={translate('providerModelId')} rules={[{ required: true, message: translate('selectAProviderModel') }]} extra={chatgptAuth?.status === 'authenticated' ? translate('theCurrentChatgptSessionSuppliesTheModel') : translate('completeChatgptSignInAboveFirst')}>
              <Select
                showSearch
                optionFilterProp="label"
                loading={codexModelsLoading}
                disabled={chatgptAuth?.status !== 'authenticated'}
                placeholder={translate('selectAModelAvailableToThisAccount')}
                options={codexModelSelectOptions(codexModels, modelDrawer)}
                onChange={selectCodexModel}
              />
            </Form.Item>
            <Form.Item name="reasoning_effort" label={translate('reasoningEffort')} extra={translate('controlsReasoningDepthActualResponseTimeMay')}>
              <Select
                allowClear
                placeholder={selectedCodexModel?.default_reasoning_effort ? translate('useModelDefault', { v0: reasoningEffortLabel(selectedCodexModel.default_reasoning_effort) }) : translate('useModelDefaultLabel')}
                options={reasoningEffortOptions(selectedCodexModel, modelDrawer)}
              />
            </Form.Item>
            <Form.Item name="service_tier" label={translate('serviceSpeedTier')} extra={translate('optionsComeFromTheCurrentCatalogLeave')}>
              <Select
                allowClear
                placeholder={selectedCodexModel?.default_service_tier ? translate('useServiceDefault', { v0: serviceTierLabel(selectedCodexModel.default_service_tier) }) : translate('useServiceDefaultLabel')}
                options={serviceTierOptions(selectedCodexModel, modelDrawer)}
              />
            </Form.Item>
          </>}
          <Form.Item name="display_name" label={translate('customerFacingName')} rules={[{ required: true, message: translate('enterACustomerFacingName') }]}><Input placeholder={translate('exampleIncidentAnalysisModel')} /></Form.Item>
          <Form.Item name="capabilities" label={translate('capabilities')}><Checkbox.Group options={capabilityOptions()} /></Form.Item>
          <Form.Item name="enabled" label={translate('accessStatus')} valuePropName="checked"><Switch checkedChildren={translate('enabled')} unCheckedChildren={translate('disable')} /></Form.Item>
          {modelDrawer !== 'create' ? <Form.Item name="is_global_default" label={translate('globalDefault')} valuePropName="checked" extra={translate('onlyEnabledModelsThatPassedTheHealth')}><Switch checkedChildren={translate('default')} unCheckedChildren={translate('nonDefault')} /></Form.Item> : null}
        </Form>
      </Drawer>
    </div>
  );
}

export function LicenseModelAccess({ licenseId }: { licenseId: string }) {
  const [routes, setRoutes] = useState<Route[]>([]);
  const [assigned, setAssigned] = useState<LicenseRoute[]>([]);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [defaultId, setDefaultId] = useState<string | undefined>();
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const [allRoutes, assignments] = await Promise.all([
        fetchItems<Route>('/api/cloud/ai/routes'),
        fetchItems<LicenseRoute>(`/api/cloud/licenses/${licenseId}/ai-routes`),
      ]);
      setRoutes(allRoutes);
      setAssigned(assignments);
      setSelectedIds(assignments.map((item) => item.route_id));
      setDefaultId(assignments.find((item) => item.is_default)?.route_id);
      setError(null);
    } catch (reason) {
      setError(errorMessage(reason));
    } finally {
      setLoading(false);
    }
  }, [licenseId]);

  useEffect(() => { void refresh(); }, [refresh]);

  const assignedById = useMemo(() => new Map(assigned.map((item) => [item.route_id, item])), [assigned]);
  const selectedRoutes = routes.filter((route) => selectedIds.includes(route.route_id));
  const usableRoutes = selectedRoutes.filter((route) => route.enabled && route.targets.some((target) => target.available));
  const selectedRoutesAreUsable = selectedIds.length > 0
    && selectedRoutes.length === selectedIds.length
    && selectedRoutes.every((route) => route.enabled && route.targets.some((target) => target.available));
  const canSave = selectedRoutesAreUsable && Boolean(defaultId) && usableRoutes.some((route) => route.route_id === defaultId);

  useEffect(() => {
    if (defaultId && !usableRoutes.some((route) => route.route_id === defaultId)) setDefaultId(undefined);
  }, [defaultId, usableRoutes]);

  async function save() {
    if (!selectedIds.length) {
      setError(translate('grantAccessToAtLeastOneModel'));
      return;
    }
    if (!defaultId) {
      setError(translate('selectADefaultFromTheAvailableRoutes'));
      return;
    }
    setSaving(true);
    setError(null);
    try {
      await apiJson(`/api/cloud/licenses/${licenseId}/ai-routes`, jsonRequest('PUT', { route_ids: selectedIds, default_route_id: defaultId }));
      setNotice(translate('licenseModelAccessUpdated'));
      await refresh();
    } catch (reason) {
      setError(errorMessage(reason));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="license-model-access">
      {error ? <Alert className="top-alert" type="warning" showIcon closable message={translate('modelAccessNotice')} description={error} onClose={() => setError(null)} /> : null}
      {notice ? <Alert className="top-alert" type="success" showIcon closable message={notice} onClose={() => setNotice(null)} /> : null}
      <Typography.Paragraph type="secondary">{translate('selectAllowedRoutesAndOneDefaultFor')}</Typography.Paragraph>
      <Select
        mode="multiple"
        allowClear
        loading={loading}
        value={selectedIds}
        onChange={(value) => setSelectedIds(value)}
        placeholder={translate('selectPermittedModelRoutes')}
        className="full-width"
        options={routes.map((route) => {
          const assignment = assignedById.get(route.route_id);
          const usable = route.enabled && route.targets.some((target) => target.available);
          return {
            value: route.route_id,
            label: translate('targets', { v0: route.name, v1: route.targets.length, v2: assignment?.is_default ? translate('currentDefault') : '' }),
            disabled: !usable,
            title: usable ? translate('eligibleDefault') : translate('noHealthyModelIsAvailableForThis'),
          };
        })}
      />
      <div className="license-model-summary">
        {selectedRoutes.length ? selectedRoutes.map((route) => (
          <div className="license-model-row" key={route.route_id}><div><strong>{route.name}</strong><span>{route.targets.length ? route.targets.map((target) => `${target.priority}. ${target.model_name}`).join('，') : translate('noModelTargetsConfigured')}</span></div><Tag color={route.enabled && route.targets.some((target) => target.available) ? 'green' : 'default'}>{route.enabled && route.targets.some((target) => target.available) ? translate('available') : translate('unavailableLabel')}</Tag></div>
        )) : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={translate('noModelRouteSelected')} />}
      </div>
      <Typography.Text className="license-model-label">{translate('defaultModelRoute')}</Typography.Text>
      <Select
        value={defaultId}
        onChange={setDefaultId}
        loading={loading}
        placeholder={translate('selectAnAvailableDefaultRoute')}
        className="full-width"
        options={usableRoutes.map((route) => ({ value: route.route_id, label: route.name }))}
      />
      {!canSave ? <Typography.Text type="warning">{translate('selectAnEnabledRouteWithAHealthy')}</Typography.Text> : null}
      <div className="license-model-actions"><Button icon={<RefreshCcw size={16} />} onClick={() => void refresh()}>{translate('refresh')}</Button><Button type="primary" loading={saving} disabled={saving || !canSave} onClick={() => void save()}>{translate('saveAccess')}</Button></div>
    </div>
  );
}

function HealthSummary({ status, latency, errorCategory }: { status: string | null; latency: number | null; errorCategory: string | null }) {
  if (status === 'healthy') return <span className="health-summary health-ok"><CheckCircle2 size={15} />{translate('healthyLabel')}{latency !== null ? ` ${latency}ms` : ''}</span>;
  if (status === 'failed') return <span className="health-summary health-failed"><XCircle size={15} />{translate('failurePrefix')}{testErrorLabel(errorCategory)}</span>;
  return <span className="health-summary health-unknown"><CircleAlert size={15} />{translate('untested')}</span>;
}

function testErrorLabel(value: string | null) {
  const labels: Record<string, string> = {
    codex_protocol_error: translate('incompatibleCodexProtocol'),
    codex_request_failed: translate('codexRuntimeRequestFailed'),
    codex_runtime_error: translate('codexRuntimeError'),
    provider_request_failed: translate('providerModelRequestFailed'),
  };
  return value ? labels[value] ?? translate('modelRequestFailed') : translate('modelRequestFailed');
}

function ChatGPTAuthTag({ status }: { status?: ChatGPTAuthStatus['status'] }) {
  if (status === 'authenticated') return <Tag color="green">{translate('signedIn')}</Tag>;
  if (status === 'pending') return <Tag color="processing">{translate('awaitingVerificationLabel')}</Tag>;
  if (status === 'failed') return <Tag color="red">{translate('verificationFailed')}</Tag>;
  if (status === 'unavailable') return <Tag color="default">{translate('runtimeUnavailable')}</Tag>;
  return <Tag>{translate('signedOut')}</Tag>;
}

function capabilityLabel(value: string) {
  return capabilityOptions().find((item) => item.value === value)?.label ?? value;
}

function codexModelSelectOptions(models: CodexModelOption[], drawer: Model | 'create' | null) {
  const options = models.map((model) => ({
    value: model.model_id,
    label: `${model.display_name}（${model.model_id}）${model.is_default ? translate('defaultLabel') : ''}`,
  }));
  if (drawer && drawer !== 'create' && drawer.auth_type === 'chatgpt_device_code' && !models.some((model) => model.model_id === drawer.upstream_model_id)) {
    options.unshift({ value: drawer.upstream_model_id, label: translate('currentSetting', { v0: drawer.display_name, v1: drawer.upstream_model_id }) });
  }
  return options;
}

function reasoningEffortOptions(model: CodexModelOption | undefined, drawer: Model | 'create' | null) {
  const values = model?.reasoning_efforts.map((option) => option.value) ?? [];
  if (drawer && drawer !== 'create' && drawer.reasoning_effort && !values.includes(drawer.reasoning_effort)) values.unshift(drawer.reasoning_effort);
  return values.map((value) => ({ value, label: reasoningEffortLabel(value) }));
}

function serviceTierOptions(model: CodexModelOption | undefined, drawer: Model | 'create' | null) {
  const values = model?.service_tiers.map((option) => option.value) ?? [];
  if (drawer && drawer !== 'create' && drawer.service_tier && !values.includes(drawer.service_tier)) values.unshift(drawer.service_tier);
  return values.map((value) => ({ value, label: serviceTierLabel(value) }));
}

function reasoningEffortLabel(value: string | null) {
  if (!value) return translate('modelDefault');
  const labels: Record<string, string> = {
    none: translate('reasoningOff'),
    minimal: translate('minimal'),
    low: translate('low'),
    medium: translate('medium'),
    high: translate('high'),
    xhigh: translate('veryHigh'),
    max: translate('maximum'),
    ultra: translate('extreme'),
  };
  return labels[value] ? `${labels[value]}（${value}）` : value;
}

function serviceTierLabel(value: string | null) {
  if (!value) return translate('serviceDefault');
  const labels: Record<string, string> = {
    default: translate('standard'),
    standard: translate('standard'),
    fast: translate('fast'),
    priority: translate('priority'),
    flex: translate('flex'),
  };
  return labels[value] ? `${labels[value]}（${value}）` : value;
}

async function fetchItems<T>(url: string): Promise<T[]> {
  return (await apiJson<{ items: T[] }>(url)).items;
}

async function apiJson<T = unknown>(url: string, options?: RequestInit): Promise<T> {
  const response = await fetch(url, options);
  if (!response.ok) {
    let detail = translate('requestFailed', { v0: response.status });
    try {
      const body = await response.json() as { detail?: unknown };
      detail = String(body.detail || detail);
    } catch {
      // Keep status-based detail when no safe server detail is available.
    }
    if (response.status === 401) window.dispatchEvent(new Event('smartops-auth-expired'));
    throw new Error(detail);
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

function jsonRequest(method: string, body: unknown): RequestInit {
  return { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
}

function errorMessage(reason: unknown) {
  return reason instanceof Error ? reason.message : translate('operationFailedTryAgainLater');
}
