import { translate } from '../i18n';
import { useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Descriptions,
  Empty,
  Form,
  Input,
  InputNumber,
  Popconfirm,
  Select,
  Space,
  Spin,
  Table,
  Tabs,
  Tag,
  Typography,
} from 'antd';
import { FlaskConical, LockKeyhole, Save, Send, ShieldCheck } from 'lucide-react';

type ApiRequest = <T>(url: string, options?: RequestInit) => Promise<T>;
type RunAction = (successMessage: string, action: () => Promise<unknown>, refresh?: boolean) => Promise<unknown>;
type RiskLevel = 'R0' | 'R1' | 'R2' | 'R3' | 'R4';
type ExecutionRiskLevel = Exclude<RiskLevel, 'R4'>;

type RiskLevelPolicy = {
  level: RiskLevel;
  name: string;
  description: string;
  execution_mode: 'auto' | 'approval' | 'blocked' | 'offline';
  approval_role: 'none' | 'operations_user' | 'system_admin' | 'dual_control' | 'offline';
  max_assets: number;
  max_tool_calls: number;
  grant_ttl_minutes: number;
  max_privilege: 'none' | 'read' | 'controlled_write' | 'privileged';
};

type RiskRule = { rule_id: string; name: string; description: string; locked: boolean };
type RiskPolicyDocument = { schema_version: number; levels: RiskLevelPolicy[]; rules: RiskRule[] };
type PolicyVersion = {
  version: string;
  status: 'draft' | 'published' | 'superseded';
  policy_hash: string;
  document?: RiskPolicyDocument;
  created_at?: string | null;
  published_at?: string | null;
};
type ToolPermission = {
  tool_name: string;
  name: string;
  description: string;
  minimum_risk: string;
  required_privilege: string;
  requires_approval: boolean;
  locked: boolean;
};
type RiskPolicyResponse = {
  published: PolicyVersion & { document: RiskPolicyDocument };
  draft: (PolicyVersion & { document: RiskPolicyDocument }) | null;
  tools: ToolPermission[];
  history: PolicyVersion[];
  security_floor: string;
};
type SimulationResult = {
  effective_risk: ExecutionRiskLevel;
  decision: string;
  factors: Record<string, string>;
  policy_version: string;
  policy_hash: string;
};

type Props = { working: boolean; request: ApiRequest; runAction: RunAction };

const levelColors: Record<RiskLevel, string> = {
  R0: 'green',
  R1: 'blue',
  R2: 'gold',
  R3: 'red',
  R4: 'magenta',
};
const executionLabels = () => ({ auto: translate('automaticAuthorization'), approval: translate('requiresApproval'), blocked: translate('executionBlocked'), offline: translate('offlineHandling') });
const roleLabels = () => ({
  none: translate('noHumanApprovalRequired'),
  operations_user: translate('operatorOrAdministrator'),
  system_admin: translate('administrator'),
  dual_control: translate('offlineOnlyEvenAfterTwoPersonReview'),
  offline: translate('offlineChangeProcess'),
});
const privilegeLabels = () => ({ none: translate('noExecutionRights'), read: translate('readOnly'), controlled_write: translate('controlledWrite'), privileged: translate('privileged') });

function jsonBody(method: string, body?: unknown): RequestInit {
  return {
    method,
    headers: { 'Content-Type': 'application/json' },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  };
}

function cloneLevels(levels: RiskLevelPolicy[]): RiskLevelPolicy[] {
  return levels.map((item) => ({ ...item }));
}

export function RiskPolicySettings({ working, request, runAction }: Props) {
  const [payload, setPayload] = useState<RiskPolicyResponse | null>(null);
  const [levels, setLevels] = useState<RiskLevelPolicy[]>([]);
  const [selectedLevel, setSelectedLevel] = useState<RiskLevel>('R0');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [simulation, setSimulation] = useState<SimulationResult | null>(null);
  const [simulationForm] = Form.useForm();

  const activeVersion = payload?.draft ?? payload?.published;
  const selected = levels.find((item) => item.level === selectedLevel);
  const hasDraft = Boolean(payload?.draft);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const next = await request<RiskPolicyResponse>('/api/settings/risk-policy');
      setPayload(next);
      setLevels(cloneLevels((next.draft ?? next.published).document.levels));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : translate('couldNotLoadRiskPolicy'));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { void load(); }, []);

  function updateSelected(patch: Partial<RiskLevelPolicy>) {
    setLevels((current) => current.map((item) => item.level === selectedLevel ? { ...item, ...patch } : item));
  }

  async function saveDraft() {
    const result = await runAction(
      translate('riskPolicyDraftSaved'),
      () => request<RiskPolicyResponse>('/api/settings/risk-policy/draft', jsonBody('PUT', { levels })),
      false,
    );
    if (result) {
      const next = result as RiskPolicyResponse;
      setPayload(next);
      setLevels(cloneLevels((next.draft ?? next.published).document.levels));
    }
  }

  async function publish() {
    const result = await runAction(
      translate('riskPolicyPublished'),
      () => request<RiskPolicyResponse>('/api/settings/risk-policy/publish', jsonBody('POST')),
      false,
    );
    if (result) {
      const next = result as RiskPolicyResponse;
      setPayload(next);
      setLevels(cloneLevels(next.published.document.levels));
    }
  }

  async function simulate(values: Record<string, unknown>) {
    const result = await runAction(
      translate('riskPolicySimulationCompleted'),
      () => request<SimulationResult>('/api/settings/risk-policy/simulate', jsonBody('POST', values)),
      false,
    );
    if (result) setSimulation(result as SimulationResult);
  }

  const approvalRows = useMemo(() => levels.map((item) => ({
    ...item,
    decision: item.level === 'R0' ? translate('automaticAuthorization') : item.level === 'R1' ? translate('singleReviewer') : item.level === 'R2' ? translate('administratorApproval') : translate('noExecutionGrant'),
  })), [levels]);

  if (loading) return <div className="risk-policy-loading"><Spin tip={translate('loadingRiskPolicy')} /></div>;
  if (error || !payload || !selected) return <Alert type="error" showIcon message={translate('couldNotLoadRiskPolicy')} description={error ?? translate('noRiskPolicyAvailable')} />;

  const levelPanel = (
    <div className="risk-policy-level-layout">
      <div className="risk-level-grid">
        {levels.map((item) => (
          <button
            type="button"
            key={item.level}
            className={`risk-level-card${selectedLevel === item.level ? ' is-selected' : ''}`}
            onClick={() => setSelectedLevel(item.level)}
          >
            <span className="risk-level-card-heading"><Tag color={levelColors[item.level]}>{item.level}</Tag><strong>{item.name}</strong></span>
            <small>{executionLabels()[item.execution_mode]}</small>
            <span>{item.description}</span>
          </button>
        ))}
      </div>
      <Card className="risk-level-editor" title={`${selected.level} · ${selected.name}`} extra={<Tag icon={<LockKeyhole size={12} />}>{translate('safetyBaselineLocked')}</Tag>}>
        <Alert className="risk-policy-inline-alert" type="info" showIcon message={translate('editNamesDescriptionsAndLimitsExecutionMode')} />
        <Form layout="vertical">
          <div className="risk-policy-form-grid">
            <Form.Item label={translate('levelName')}><Input value={selected.name} maxLength={32} onChange={(event) => updateSelected({ name: event.target.value })} /></Form.Item>
            <Form.Item label={translate('executionMode')}><Input value={executionLabels()[selected.execution_mode]} disabled /></Form.Item>
            <Form.Item className="risk-policy-form-wide" label={translate('levelDescription')}><Input.TextArea value={selected.description} rows={3} maxLength={240} showCount onChange={(event) => updateSelected({ description: event.target.value })} /></Form.Item>
            <Form.Item label={translate('approvalRole')}><Input value={roleLabels()[selected.approval_role]} disabled /></Form.Item>
            <Form.Item label={translate('maximumPrivilege')}><Input value={privilegeLabels()[selected.max_privilege]} disabled /></Form.Item>
            <Form.Item label={translate('assetLimitPerTask')}>
              <InputNumber min={selected.level === 'R0' ? 1 : selected.level === 'R1' || selected.level === 'R2' ? 1 : 0} max={selected.level === 'R0' ? 1 : selected.level === 'R1' ? 10 : selected.level === 'R2' ? 50 : 0} disabled={selected.level === 'R3' || selected.level === 'R4'} value={selected.max_assets} onChange={(value) => updateSelected({ max_assets: value ?? 0 })} />
            </Form.Item>
            <Form.Item label={translate('maximumToolCalls')}><InputNumber min={selected.level === 'R3' || selected.level === 'R4' ? 0 : 1} max={16} disabled={selected.level === 'R3' || selected.level === 'R4'} value={selected.max_tool_calls} onChange={(value) => updateSelected({ max_tool_calls: value ?? 0 })} /></Form.Item>
            <Form.Item label={translate('grantLifetimeMinutes')}><InputNumber min={selected.level === 'R3' || selected.level === 'R4' ? 0 : 1} max={15} disabled={selected.level === 'R3' || selected.level === 'R4'} value={selected.grant_ttl_minutes} onChange={(value) => updateSelected({ grant_ttl_minutes: value ?? 0 })} /></Form.Item>
          </div>
        </Form>
      </Card>
    </div>
  );

  const rulesPanel = (
    <Table
      rowKey="rule_id"
      pagination={false}
      dataSource={(activeVersion ?? payload.published).document.rules}
      columns={[
        { title: translate('rules'), dataIndex: 'name', width: 220 },
        { title: translate('decisionLogic'), dataIndex: 'description' },
        { title: translate('status'), dataIndex: 'locked', width: 120, render: () => <Tag icon={<LockKeyhole size={12} />} color="blue">{translate('systemLocked')}</Tag> },
      ]}
    />
  );

  const approvalPanel = (
    <Table
      rowKey="level"
      pagination={false}
      dataSource={approvalRows}
      columns={[
        { title: translate('riskLevelLabel'), dataIndex: 'level', width: 110, render: (value: RiskLevel) => <Tag color={levelColors[value]}>{value}</Tag> },
        { title: translate('handling'), dataIndex: 'decision', width: 180 },
        { title: translate('responsibleParty'), dataIndex: 'approval_role', render: (value: keyof ReturnType<typeof roleLabels>) => roleLabels()[value] },
        { title: translate('executionGrant'), dataIndex: 'execution_mode', width: 150, render: (value: keyof ReturnType<typeof executionLabels>) => executionLabels()[value] },
      ]}
    />
  );

  const toolsPanel = payload.tools.length ? (
    <>
      <Alert className="risk-policy-inline-alert" type="info" showIcon message={translate('theToolRegistrySetsTheMinimumRisk')} />
      <Table
        rowKey="tool_name"
        size="small"
        dataSource={payload.tools}
        pagination={{ pageSize: 8, showSizeChanger: false }}
        columns={[
          { title: translate('tool'), dataIndex: 'name', width: 210 },
          { title: translate('toolId'), dataIndex: 'tool_name', width: 220, render: (value: string) => <Typography.Text code>{value}</Typography.Text> },
          { title: translate('description'), dataIndex: 'description' },
          { title: translate('minimumRisk'), dataIndex: 'minimum_risk', width: 100, render: (value: string) => <Tag color={value === 'dynamic' ? 'purple' : levelColors[value as RiskLevel]}>{value === 'dynamic' ? translate('dynamicEvaluation') : value}</Tag> },
          { title: translate('privilege'), dataIndex: 'required_privilege', width: 120, render: (value: keyof ReturnType<typeof privilegeLabels>) => privilegeLabels()[value] ?? value },
        ]}
      />
    </>
  ) : <Empty description={translate('noRegisteredExecutionTools')} />;

  const simulationPanel = (
    <div className="risk-simulation-grid">
      <Card title={translate('simulationInput')} extra={<FlaskConical size={17} />}>
        <Form form={simulationForm} layout="vertical" initialValues={{ suggested_risk: 'R0', tool_risk: 'R0', command_policy_risk: 'R0', asset_criticality_risk: 'R0', actor_permission_risk: 'R0', asset_count: 1, use_draft: hasDraft }} onFinish={(values) => void simulate(values)}>
          {[
            ['suggested_risk', translate('aiRiskEstimate')],
            ['tool_risk', translate('minimumToolRisk')],
            ['command_policy_risk', translate('commandPrivilegeRisk')],
            ['asset_criticality_risk', translate('assetCriticalityRisk')],
            ['actor_permission_risk', translate('operatorPrivilegeRisk')],
          ].map(([name, label]) => <Form.Item key={name} name={name} label={label}><Select options={['R0', 'R1', 'R2', 'R3'].map((value) => ({ value, label: value }))} /></Form.Item>)}
          <Form.Item name="asset_count" label={translate('targetAssetCount')}><InputNumber min={1} max={1000} /></Form.Item>
          <Form.Item name="use_draft" label={translate('simulationVersion')}><Select options={[{ value: false, label: translate('published', { v0: payload.published.version }) }, ...(hasDraft ? [{ value: true, label: translate('draft', { v0: payload.draft?.version }) }] : [])]} /></Form.Item>
          <Button type="primary" htmlType="submit" icon={<FlaskConical size={16} />}>{translate('runSimulation')}</Button>
        </Form>
      </Card>
      <Card title={translate('decision')}>
        {simulation ? (
          <div className="risk-simulation-result">
            <Tag className="risk-simulation-level" color={levelColors[simulation.effective_risk]}>{simulation.effective_risk}</Tag>
            <Typography.Title level={4}>{simulation.decision}</Typography.Title>
            <Typography.Text type="secondary">{translate('policyVersion')}{simulation.policy_version}</Typography.Text>
            <Descriptions bordered size="small" column={1}>
              {Object.entries(simulation.factors).map(([name, value]) => <Descriptions.Item key={name} label={name}>{value}</Descriptions.Item>)}
            </Descriptions>
          </div>
        ) : <Empty description={translate('enterConditionsAndRunTheSimulationTo')} />}
      </Card>
    </div>
  );

  const historyPanel = (
    <Table
      rowKey="version"
      pagination={false}
      dataSource={payload.history}
      columns={[
        { title: translate('version'), dataIndex: 'version', width: 180 },
        { title: translate('status'), dataIndex: 'status', width: 120, render: (value: string) => <Tag color={value === 'published' ? 'green' : value === 'draft' ? 'blue' : 'default'}>{value === 'published' ? translate('publishedLabel') : value === 'draft' ? translate('draftLabel') : translate('archived')}</Tag> },
        { title: translate('policyDigest'), dataIndex: 'policy_hash', render: (value: string) => <Typography.Text code>{value.slice(0, 16)}</Typography.Text> },
        { title: translate('publishedAt'), dataIndex: 'published_at', render: (value: string | null) => value ? new Date(value).toLocaleString('zh-CN') : '-' },
      ]}
    />
  );

  return (
    <section className="risk-policy-settings" aria-label={translate('riskPolicy')}>
      <div className="risk-policy-toolbar">
        <div>
          <Space wrap>
            <Typography.Title level={5}>{translate('r0R4RiskPolicy')}</Typography.Title>
            <Tag color="green" icon={<ShieldCheck size={13} />}>{translate('publishedLabel')} {payload.published.version}</Tag>
            {payload.draft ? <Tag color="blue">{translate('draftLabel')} {payload.draft.version}</Tag> : null}
          </Space>
          <Typography.Text type="secondary">{translate('manageRiskDefinitionsApprovalRequirementsAndExecution')}</Typography.Text>
        </div>
        <Space>
          <Button icon={<Save size={16} />} loading={working} onClick={() => void saveDraft()}>{translate('saveDraft')}</Button>
          <Popconfirm
            title={translate('publishRiskPolicy')}
            description={translate('theNewPolicyAppliesToFutureTasks')}
            okText={translate('confirmPublication')}
            cancelText={translate('cancel')}
            disabled={!hasDraft}
            onConfirm={() => void publish()}
          >
            <Button type="primary" icon={<Send size={16} />} loading={working} disabled={!hasDraft}>{translate('publishPolicy')}</Button>
          </Popconfirm>
        </Space>
      </div>
      <Alert type="warning" showIcon message={payload.security_floor} />
      <Tabs
        className="risk-policy-tabs"
        defaultActiveKey="levels"
        items={[
          { key: 'levels', label: translate('riskLevelLabel'), children: levelPanel },
          { key: 'rules', label: translate('decisionRules'), children: rulesPanel },
          { key: 'approval', label: translate('approvalMatrix'), children: approvalPanel },
          { key: 'tools', label: translate('toolPrivileges'), children: toolsPanel },
          { key: 'simulation', label: translate('policySimulation'), children: simulationPanel },
          { key: 'history', label: translate('versionHistory'), children: historyPanel },
        ]}
      />
    </section>
  );
}
