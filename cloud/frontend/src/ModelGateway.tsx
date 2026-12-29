import { apiJson } from './api';
import { translate } from './i18n';
import { useCallback, useEffect, useState } from 'react';
import { Alert, Button, Card, Drawer, Empty, Form, Input, InputNumber, Popconfirm, Select, Space, Switch, Table, Tag, Tooltip, Typography } from 'antd';
import { ListOrdered, Pencil, Plus, RefreshCcw, Trash2 } from 'lucide-react';
import { formatChinaTime } from './time';

type Model = { model_id: string; display_name: string; enabled: boolean; last_test_status: string | null };
type RouteTarget = { model_id: string; model_name: string; provider_name: string; priority: number; available: boolean };
type Route = { route_id: string; name: string; workload: string; enabled: boolean; targets: RouteTarget[]; created_at: string };
type Usage = { request_id: string; license_id: string; installation_id: string; result: string; status_category: string; attempt_count: number; latency_ms: number | null; total_tokens: number | null; created_at: string };
type RouteValues = { name: string; enabled: boolean };
type TargetValue = { model_id: string; priority: number };

export function ModelGateway() {
  const [routes, setRoutes] = useState<Route[]>([]);
  const [models, setModels] = useState<Model[]>([]);
  const [usage, setUsage] = useState<Usage[]>([]);
  const [loading, setLoading] = useState(true);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [routeDrawer, setRouteDrawer] = useState<Route | 'create' | null>(null);
  const [targetRoute, setTargetRoute] = useState<Route | null>(null);
  const [targetValues, setTargetValues] = useState<TargetValue[]>([]);
  const [routeForm] = Form.useForm<RouteValues>();

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const [routeResponse, modelResponse, usageResponse] = await Promise.all([
        apiJson<{ items: Route[] }>('/api/cloud/ai/routes'),
        apiJson<{ items: Model[] }>('/api/cloud/ai/models'),
        apiJson<{ items: Usage[] }>('/api/cloud/ai/usage?limit=100'),
      ]);
      setRoutes(routeResponse.items);
      setModels(modelResponse.items);
      setUsage(usageResponse.items);
      setError(null);
    } catch (reason) {
      setError(errorMessage(reason));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void refresh(); }, [refresh]);

  function openRoute(value: Route | 'create') {
    setRouteDrawer(value);
    routeForm.resetFields();
    routeForm.setFieldsValue(value === 'create' ? { enabled: true } : { name: value.name, enabled: value.enabled });
  }

  function openTargets(route: Route) {
    setTargetRoute(route);
    setTargetValues(route.targets.length ? route.targets.map((target) => ({ model_id: target.model_id, priority: target.priority })) : [{ model_id: '', priority: 1 }]);
  }

  async function saveRoute(values: RouteValues) {
    setWorking(true);
    try {
      const isNew = routeDrawer === 'create';
      const url = isNew ? '/api/cloud/ai/routes' : '/api/cloud/ai/routes/' + routeDrawer?.route_id;
      await apiJson(url, jsonRequest(isNew ? 'POST' : 'PATCH', values));
      setRouteDrawer(null);
      setNotice(isNew ? translate('modelRouteCreatedSetUpThePrimary') : translate('modelRouteUpdated'));
      await refresh();
    } catch (reason) {
      setError(errorMessage(reason));
    } finally {
      setWorking(false);
    }
  }

  async function saveTargets() {
    if (!targetRoute) return;
    const targets = targetValues.filter((item) => item.model_id);
    if (!targets.length) {
      setError(translate('selectAtLeastOneModelTarget'));
      return;
    }
    setWorking(true);
    try {
      await apiJson('/api/cloud/ai/routes/' + targetRoute.route_id + '/targets', jsonRequest('PUT', { targets }));
      setTargetRoute(null);
      setNotice(translate('modelRouteTargetsUpdated'));
      await refresh();
    } catch (reason) {
      setError(errorMessage(reason));
    } finally {
      setWorking(false);
    }
  }

  async function deleteRoute(route: Route) {
    setWorking(true);
    try {
      await apiJson('/api/cloud/ai/routes/' + route.route_id, { method: 'DELETE' });
      setNotice(translate('modelRouteDeleted'));
      await refresh();
    } catch (reason) {
      setError(errorMessage(reason));
    } finally {
      setWorking(false);
    }
  }

  const usableModels = models.filter((model) => model.enabled && model.last_test_status === 'healthy');

  return (
    <section className="model-management">
      <div className="page-heading compact-heading">
        <div>
          <Typography.Title level={3}>{translate('modelGateway')}</Typography.Title>
          <Typography.Paragraph type="secondary">{translate('centerConnectsOnlyToWardfinchCloudAssign')}</Typography.Paragraph>
        </div>
        <Space wrap>
          <Button icon={<RefreshCcw size={16} />} loading={loading} onClick={() => void refresh()}>{translate('refresh')}</Button>
          <Button type="primary" icon={<Plus size={16} />} onClick={() => openRoute('create')}>{translate('addModelRoute')}</Button>
        </Space>
      </div>
      {error ? <Alert className="top-alert" type="warning" showIcon closable message={translate('modelGatewayNotice')} description={error} onClose={() => setError(null)} /> : null}
      {notice ? <Alert className="top-alert" type="success" showIcon closable message={notice} onClose={() => setNotice(null)} /> : null}

      <Card title={translate('modelRoutes')} size="small" className="model-panel">
        <Table<Route>
          rowKey="route_id"
          size="small"
          loading={loading}
          pagination={false}
          scroll={{ x: 920 }}
          dataSource={routes}
          locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={translate('noModelRoutes')} /> }}
          columns={[
            { title: translate('stableAlias'), dataIndex: 'name', width: 170 },
            { title: translate('scenario'), dataIndex: 'workload', width: 118, render: () => translate('incidentAnalysis') },
            { title: translate('modelTargets'), width: 310, render: (_, route) => route.targets.length ? route.targets.map((target) => <Tag color={target.available ? 'blue' : 'default'} key={target.model_id}>{target.priority}. {target.model_name} / {target.provider_name}</Tag>) : <Tag color="warning">{translate('notConfigured')}</Tag> },
            { title: translate('status'), width: 100, render: (_, route) => <Tag color={route.enabled ? 'green' : 'default'}>{route.enabled ? translate('enabled') : translate('disable')}</Tag> },
            {
              title: translate('actions'), fixed: 'right', width: 134,
              render: (_, route) => <Space size={2}>
                <Tooltip title={translate('setPrimaryAndFallbackModels')}><Button aria-label={translate('setPrimaryAndFallbackModels')} type="text" size="small" icon={<ListOrdered size={16} />} onClick={() => openTargets(route)} /></Tooltip>
                <Tooltip title={translate('editModelRoute')}><Button aria-label={translate('editModelRoute')} type="text" size="small" icon={<Pencil size={16} />} onClick={() => openRoute(route)} /></Tooltip>
                <Popconfirm title={translate('deleteThisModelRoute')} description={translate('routesGrantedToLicensesCannotBeDeleted')} okText={translate('delete')} cancelText={translate('cancel')} okButtonProps={{ danger: true }} onConfirm={() => void deleteRoute(route)}><Tooltip title={translate('deleteModelRoute')}><Button aria-label={translate('deleteModelRoute')} type="text" danger size="small" icon={<Trash2 size={16} />} /></Tooltip></Popconfirm>
              </Space>,
            },
          ]}
        />
      </Card>

      <Card title={translate('requestHistory')} size="small" className="model-panel">
        <Table<Usage>
          rowKey="request_id"
          size="small"
          loading={loading}
          pagination={{ pageSize: 10, showSizeChanger: false }}
          scroll={{ x: 980 }}
          dataSource={usage}
          columns={[
            { title: translate('time'), dataIndex: 'created_at', width: 178, render: formatChinaTime },
            { title: translate('license'), dataIndex: 'license_id', width: 130, ellipsis: true },
            { title: translate('installation'), dataIndex: 'installation_id', width: 138, ellipsis: true },
            { title: translate('result'), dataIndex: 'result', width: 92, render: (value: string) => <Tag color={value === 'success' ? 'green' : 'red'}>{value === 'success' ? translate('successful') : translate('failed')}</Tag> },
            { title: translate('attempt'), dataIndex: 'attempt_count', width: 70 },
            { title: translate('latency'), dataIndex: 'latency_ms', width: 88, render: (value: number | null) => value === null ? '-' : String(value) + 'ms' },
            { title: 'Token', dataIndex: 'total_tokens', width: 76, render: (value: number | null) => value ?? '-' },
            { title: translate('statusCategory'), dataIndex: 'status_category', width: 170 },
          ]}
        />
      </Card>

      <Drawer title={routeDrawer === 'create' ? translate('addModelRoute') : translate('editModelRouteLabel') + (routeDrawer?.name ?? '')} width={440} open={Boolean(routeDrawer)} onClose={() => setRouteDrawer(null)} extra={<Button type="primary" loading={working} onClick={() => routeForm.submit()}>{translate('save')}</Button>}>
        <Form form={routeForm} layout="vertical" preserve={false} onFinish={(values) => void saveRoute(values)}>
          <Form.Item name="name" label={translate('stableAlias')} rules={[{ required: true, message: translate('enterACustomerFacingModelAlias') }]} extra={translate('exampleStandardIncidentAnalysisYouCanSwitch')}><Input /></Form.Item>
          <Form.Item name="enabled" label={translate('accessStatus')} valuePropName="checked"><Switch checkedChildren={translate('enabled')} unCheckedChildren={translate('disable')} /></Form.Item>
        </Form>
      </Drawer>

      <Drawer title={translate('configureModelTargets') + (targetRoute?.name ?? '')} width={560} open={Boolean(targetRoute)} onClose={() => setTargetRoute(null)} extra={<Button type="primary" loading={working} onClick={() => void saveTargets()}>{translate('saveTargets')}</Button>}>
        <Alert type="info" showIcon message={translate('fallbackModelsAreTriedInPriorityOrder')} />
        {targetValues.map((target, index) => (
          <Space key={target.model_id + '-' + index} className="gateway-target-row" wrap>
            <InputNumber min={1} max={100} value={target.priority} onChange={(value) => setTargetValues((items) => items.map((item, itemIndex) => itemIndex === index ? { ...item, priority: Number(value ?? index + 1) } : item))} />
            <Select className="gateway-target-select" value={target.model_id || undefined} placeholder={translate('selectAHealthyModel')} options={usableModels.map((model) => ({ value: model.model_id, label: model.display_name }))} onChange={(value) => setTargetValues((items) => items.map((item, itemIndex) => itemIndex === index ? { ...item, model_id: value } : item))} />
            <Tooltip title={translate('removeThisTarget')}><Button type="text" danger icon={<Trash2 size={16} />} disabled={targetValues.length === 1} onClick={() => setTargetValues((items) => items.filter((_, itemIndex) => itemIndex !== index))} /></Tooltip>
          </Space>
        ))}
        <Button icon={<Plus size={16} />} onClick={() => setTargetValues((items) => [...items, { model_id: '', priority: items.length + 1 }])}>{translate('addFallbackModel')}</Button>
      </Drawer>
    </section>
  );
}

function jsonRequest(method: string, body: unknown): RequestInit {
  return { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
}

function errorMessage(reason: unknown) {
  return reason instanceof Error ? reason.message : translate('operationFailedTryAgainLater');
}
