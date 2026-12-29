import { signInIssue, type LoginValues, type SignInIssue } from '../../../frontend_shared/signIn';
import React, { useEffect, useMemo, useState } from 'react';
import ReactDOM from 'react-dom/client';
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  ConfigProvider,
  Descriptions,
  Drawer,
  Form,
  Input,
  InputNumber,
  Layout,
  Menu,
  Modal,
  Progress,
  Segmented,
  Select,
  Space,
  Statistic,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Typography,
  theme as antdTheme,
} from 'antd';
import { WeeklyReports, type WeeklyReportRow } from './reports/WeeklyReports';
import { LanguageSwitch, signedIn, useLanguage, languageOptions, type Locale, translate } from './i18n';
import type { FormInstance } from 'antd';
import {
  Bell,
  CheckCircle2,
  ClipboardCopy,
  Database,
  FileClock,
  KeyRound,
  ListChecks,
  Mail,
  Network,
  Plus,
  RefreshCcw,
  Server,
  Settings2,
  SquareTerminal,
  LogOut,
  ShieldCheck,
  Shield,
  UsersRound,
} from 'lucide-react';
import { AssetManagement } from './assets/AssetManagement';
import type { AssetRow, CredentialRow } from './assets/AssetManagement';
import { CredentialManagement } from './credentials/CredentialManagement';
import { OperationHistory } from './operations/OperationHistory';
import { NotificationSettings } from './notifications/NotificationSettings';
import { SystemSettings } from './settings/SystemSettings';
import type { AIConfigStatus } from './settings/SystemSettings';
import { InspectionManagement, inspectionTemplateLabel } from './inspections/InspectionManagement';
import type { CollectionJobRow, CollectionRunRow, CollectionTemplate } from './inspections/InspectionManagement';
import { ApprovalCenter, EventCenter } from './events/EventApprovalManagement';
import type { ActionRunRow, ApprovalRow, IncidentRow } from './events/EventApprovalManagement';
import { UserManagement } from './users/UserManagement';
import { MessageIntegration } from './im/MessageIntegration';
import { ExecutionCenter } from './execution/ExecutionCenter';
import { severityColor, statusColor } from './overview/tagColors';
import { RuleInventory } from './security/RuleInventory';
import { ListenerScope } from './security/ListenerScope';
import { SecurityCenter } from './security/SecurityCenter';
import { OperationsBrief, type BriefIncident } from './overview/OperationsBrief';
import { CommandHero, MetricCard } from './overview/OverviewSummary';
import { formatChinaTime } from './time';
import './styles.css';

type CountMap = Record<string, number>;
type CenterSection = 'brief' | 'security' | 'baselines' | 'listeners' | 'rules' | 'overview' | 'assets' | 'credentials' | 'collection' | 'execution' | 'incidents' | 'approvals' | 'audit' | 'reports' | 'im' | 'notifications' | 'license' | 'users' | 'settings';
type ModalKey = 'asset' | 'collection' | 'approval' | 'im' | 'directIm' | 'directBinding' | 'license' | null;
type AuthUser = { username: string; role: 'system_admin' | 'operations_user'; role_label: string };

const INITIAL_LOAD_RETRY_DELAYS_MS = [400, 1200];

type RecentItem = {
  type: string;
  id: string;
  title: string;
  severity?: string;
  status?: string;
  asset_ids?: string[];
  ai_summary?: string | null;
  approval_request_id?: string | null;
  approval_status?: string | null;
  playbook_id?: string | null;
  action_run_id?: string | null;
  action_status?: string | null;
  verification_status?: string | null;
  verification_summary?: string | null;
};

type OverviewData = {
  license: { status: string; reason: string; max_assets: number | null; last_heartbeat_at: string | null; enabled_features?: string[]; allowed_modes?: string[] };
  asset_summary: { total: number; limit: number | null; by_type: CountMap; by_health: CountMap };
  collection_summary: { total_runs: number; success_runs: number; failed_runs: number; health_percent: number };
  incident_summary: { total: number; open: number; by_severity: CountMap; by_status: CountMap };
  approval_summary: { total: number; pending: number; by_status: CountMap };
  action_summary: { total: number; success: number; failed: number; success_rate: number };
  loop_summary: {
    collection_runs: number;
    detected_incidents: number;
    ai_analyses: number;
    pending_approvals: number;
    executed_actions: number;
    verified_actions: number;
    audit_events: number;
  };
  recent_items: RecentItem[];
};

type CollectionScheduleFormValues = {
  name: string;
  asset_ids: string[];
  template_id: string;
  scheduleMode: 'manual' | 'preset' | 'custom';
  schedulePreset?: string;
  customCron?: string;
  timezone: string;
};

type PlaybookOptionRow = {
  playbook_id: string;
  name: string;
  asset_types: string[];
  risk_level: string;
  risk_label: string;
  requires_approval: boolean;
  is_read_only: boolean;
  audit_category: string;
  safety_summary: string;
  default_params: Record<string, string | null>;
};

type IMChannelRow = {
  locale?: Locale;
  channel_id: string;
  channel_type: 'feishu' | 'dingtalk' | 'wecom';
  enabled: boolean;
  has_signing_secret: boolean;
};

type DirectIMConnectionRow = { connection_id: string; platform: 'qq' | 'wechat'; name: string; enabled: boolean; status: string; has_credentials: boolean; last_error?: string | null };
type DirectIMBindingRow = { binding_id: string; connection_id: string; user_id: number; username?: string | null; role?: string | null; external_user_id?: string | null; status: string; last_seen_at?: string | null };
type UserRow = { id: number; username: string; role: 'system_admin' | 'operations_user'; is_active: boolean };

type CenterPayload = {
  overview: OverviewData | null;
  assets: AssetRow[];
  credentials: CredentialRow[];
  collectionJobs: CollectionJobRow[];
  collectionRuns: CollectionRunRow[];
  collectionTemplates: CollectionTemplate[];
  playbooks: PlaybookOptionRow[];
  incidents: IncidentRow[];
  approvals: ApprovalRow[];
  actionRuns: ActionRunRow[];
  weeklyReports: WeeklyReportRow[];
  imChannels: IMChannelRow[];
  directIMConnections: DirectIMConnectionRow[];
  directIMBindings: DirectIMBindingRow[];
  users: UserRow[];
  aiConfig: AIConfigStatus | null;
};

type PendingItem = { label: string; value: number; color: string; section: CenterSection };

const emptyPayload: CenterPayload = {
  overview: null,
  assets: [],
  credentials: [],
  collectionJobs: [],
  collectionRuns: [],
  collectionTemplates: [],
  playbooks: [],
  incidents: [],
  approvals: [],
  actionRuns: [],
  weeklyReports: [],
  imChannels: [],
  directIMConnections: [],
  directIMBindings: [],
  users: [],
  aiConfig: null,
};

const statusText = (): Record<string, string> => ({
  active: translate('active'),
  grace: translate('gracePeriod'),
  read_only: translate('readOnly'),
  unlicensed: translate('unlicensed'),
  healthy: translate('healthy'),
  warning: translate('needsAttention'),
  unknown: translate('unknown'),
  open: translate('open'),
  pending: translate('pendingApproval'),
  approved: translate('approved'),
  rejected: translate('rejected'),
  success: translate('successful'),
  failed: translate('failed'),
  partial_failure: translate('partiallyFailed'),
  queued: translate('queued'),
  running: translate('running'),
  cancelled: translate('cancelled'),
  uncertain: translate('uncertainResultDoNotRepeatTheAction'),
});

const collectionSchedulePresets = () => ([
  { value: '*/5 * * * *', label: translate('every5Minutes') },
  { value: '0 * * * *', label: translate('hourly') },
  { value: '0 2 * * *', label: translate('dailyAt0200') },
  { value: '0 9 * * 1-5', label: translate('weekdaysAt0900') },
]);

const COLLECTION_RUN_POLL_INTERVAL_MS = 5_000;

const severityText = (): Record<string, string> => ({
  critical: translate('critical'),
  high: translate('high'),
  medium: translate('medium'),
  low: translate('low'),
});

const assetTypeText = (): Record<string, string> => ({
  host_linux: translate('linuxHost'),
  nginx: 'Nginx',
  caddy: 'Caddy',
});

const authTypeText = (): Record<string, string> => ({
  password: translate('password'),
  private_key: translate('sshPrivateKey'),
  token: 'Token',
  api_key: 'API Key',
  database: translate('databaseAccount'),
  cloud_access_key: translate('cloudAccessKey'),
});

const featureText = (): Record<string, string> => ({
  collection: translate('collection'),
  ai_analysis: translate('aiAnalysis'),
  playbook_execution: translate('controlledAgentExecution'),
  weekly_report: translate('weeklyReport'),
  playbook: translate('controlledExecutionMode'),
});

const channelTypeText = (): Record<string, string> => ({
  feishu: translate('feishu'),
  dingtalk: translate('dingtalk'),
  wecom: translate('wecom'),
  console: translate('consoleApproval'),
});

const playbookText = (): Record<string, string> => ({
  nginx_reload: translate('reloadNginx'),
  nginx_config_test: translate('validateNginxConfiguration'),
  caddy_reload: translate('reloadCaddy'),
  caddy_config_test: translate('validateCaddyConfiguration'),
});

const auditCategoryText = (): Record<string, string> => ({
  readonly_validation: translate('readOnlyVerification'),
  service_change: translate('serviceChange'),
  只读验证: translate('readOnlyVerification'),
  服务变更: translate('serviceChange'),
});

const loopLabels = (): Array<[keyof OverviewData['loop_summary'], string]> => ([
  ['collection_runs', translate('collection')],
  ['detected_incidents', translate('detection')],
  ['ai_analyses', translate('aiAnalysis')],
  ['pending_approvals', translate('pendingApproval')],
  ['executed_actions', translate('executed')],
  ['verified_actions', translate('verified')],
  ['audit_events', translate('audit')],
]);

function App() {
  const { t, locale } = useLanguage();
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [authChecking, setAuthChecking] = useState(true);
  const [authWorking, setAuthWorking] = useState(false);
  const [authError, setAuthError] = useState<SignInIssue | null>(null);
  const [payload, setPayload] = useState<CenterPayload>(emptyPayload);
  const [activeSection, setActiveSection] = useState<CenterSection>('brief');
  const [loading, setLoading] = useState(true);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [modal, setModal] = useState<ModalKey>(null);
  const [briefIncident, setBriefIncident] = useState<BriefIncident>();
  const [selectedIncident, setSelectedIncident] = useState<IncidentRow | null>(null);
  const [detail, setDetail] = useState<{ title: string; content: React.ReactNode } | null>(null);
  const [assetForm] = Form.useForm();
  const [collectionForm] = Form.useForm();
  const templateId = Form.useWatch('template_id', collectionForm);
  const scheduleMode = Form.useWatch('scheduleMode', collectionForm) ?? 'manual';
  const [approvalForm] = Form.useForm();

  function openInspection(templateId: string, assetId?: string) {
    collectionForm.resetFields();
    collectionForm.setFieldsValue({
      name: inspectionTemplateLabel(templateId), template_id: templateId,
      asset_ids: assetId ? [assetId] : [],
    });
    setModal('collection');
  }
  const [imForm] = Form.useForm();
  const [directImForm] = Form.useForm();
  const [directBindingForm] = Form.useForm();
  const [licenseForm] = Form.useForm();
  const [loginForm] = Form.useForm<LoginValues>();

  useEffect(() => {
    setNotice(null);
    if (activeSection !== 'incidents' || !currentUser) setBriefIncident(undefined);
  }, [activeSection, locale, currentUser?.username]);

  async function refreshData() {
    setLoading(true);
    const failures: string[] = [];
    const [
      overview,
      assets,
      credentials,
      collectionJobs,
      collectionRuns,
      collectionTemplates,
      playbooks,
      incidents,
      approvals,
      actionRuns,
      weeklyReports,
      imChannels,
      directIMConnections,
      directIMBindings,
      users,
      aiConfig,
    ] = await Promise.all([
      loadInitialData<OverviewData | null>(translate('overviewData'), '/api/dashboard', () => apiJson<OverviewData>('/api/dashboard'), null, failures),
      loadInitialData(translate('assetList'), '/api/assets', () => fetchItems<AssetRow>('/api/assets'), [], failures),
      loadInitialData(translate('credentials'), '/api/credentials', () => fetchItems<CredentialRow>('/api/credentials'), [], failures),
      loadInitialData(translate('inspectionsLabel'), '/api/collection/jobs', () => fetchItems<CollectionJobRow>('/api/collection/jobs'), [], failures),
      loadInitialData(translate('inspectionHistory'), '/api/collection/runs', () => fetchItems<CollectionRunRow>('/api/collection/runs'), [], failures),
      loadInitialData(translate('inspectionTemplates'), '/api/collection/templates', () => fetchItems<CollectionTemplate>('/api/collection/templates'), [], failures),
      loadInitialData(translate('playbooks'), '/api/playbooks', () => fetchItems<PlaybookOptionRow>('/api/playbooks'), [], failures),
      loadInitialData(translate('incidents'), '/api/incidents', () => fetchItems<IncidentRow>('/api/incidents'), [], failures),
      loadInitialData(translate('approvals'), '/api/approvals', () => fetchItems<ApprovalRow>('/api/approvals'), [], failures),
      loadInitialData(translate('executionHistory'), '/api/action-runs', () => fetchItems<ActionRunRow>('/api/action-runs'), [], failures),
      loadInitialData(translate('weeklyReport'), '/api/reports/weekly', () => fetchItems<WeeklyReportRow>('/api/reports/weekly'), [], failures),
      loadInitialData(translate('messaging'), '/api/im/channels', () => fetchItems<IMChannelRow>('/api/im/channels'), [], failures),
      currentUser?.role === 'system_admin'
        ? loadInitialData(translate('chatConnections'), '/api/im/direct-connections', () => fetchItems<DirectIMConnectionRow>('/api/im/direct-connections'), [], failures)
        : Promise.resolve([] as DirectIMConnectionRow[]),
      currentUser?.role === 'system_admin'
        ? loadInitialData(translate('chatBindings'), '/api/im/direct-bindings', () => fetchItems<DirectIMBindingRow>('/api/im/direct-bindings'), [], failures)
        : Promise.resolve([] as DirectIMBindingRow[]),
      currentUser?.role === 'system_admin'
        ? loadInitialData(translate('users'), '/api/users', () => fetchItems<UserRow>('/api/users'), [], failures)
        : Promise.resolve([] as UserRow[]),
      loadInitialData<AIConfigStatus | null>(translate('aiServiceStatus'), '/api/ai/config', () => apiJson<AIConfigStatus>('/api/ai/config'), null, failures),
    ]);
    setPayload({ overview, assets, credentials, collectionJobs, collectionRuns, collectionTemplates, playbooks, incidents, approvals, actionRuns, weeklyReports, imChannels, directIMConnections, directIMBindings, users, aiConfig });
    setError(failures.length ? translate('unableToLoad', { v0: failures.join('；') }) : null);
    setLoading(false);
  }

  useEffect(() => {
    const hasActiveRun = payload.collectionRuns.some(
      (run) => run.status === 'queued' || run.status === 'running',
    );
    if (activeSection !== 'collection' || !hasActiveRun) return undefined;

    let cancelled = false;
    let timer: number | undefined;
    const pollCollectionRuns = async () => {
      try {
        const collectionRuns = await fetchItems<CollectionRunRow>('/api/collection/runs');
        if (!cancelled) setPayload((current) => ({ ...current, collectionRuns }));
      } catch {
        if (!cancelled) setError(translate('unableToRefreshRunStatusTryAgain'));
      } finally {
        if (!cancelled) timer = window.setTimeout(pollCollectionRuns, COLLECTION_RUN_POLL_INTERVAL_MS);
      }
    };
    timer = window.setTimeout(pollCollectionRuns, COLLECTION_RUN_POLL_INTERVAL_MS);

    return () => {
      cancelled = true;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [activeSection, payload.collectionRuns]);

  useEffect(() => {
    apiJson<AuthUser>('/api/auth/me')
      .then((user) => {
        signedIn(user.username, true);
        setCurrentUser(user);
        setActiveSection('brief');
      })
      .catch(() => setCurrentUser(null))
      .finally(() => setAuthChecking(false));
    const resetAuth = () => setCurrentUser(null);
    window.addEventListener('smartops-auth-expired', resetAuth);
    return () => window.removeEventListener('smartops-auth-expired', resetAuth);
  }, []);

  async function submitLogin(values: LoginValues) {
    setAuthWorking(true);
    try {
      const user = await apiJson<AuthUser>('/api/auth/login', postBody(values));
      setAuthError(null);
      signedIn(user.username, false);
      setCurrentUser(user);
      loginForm.resetFields(['password', 'otp']);
      setActiveSection('brief');
    } catch (err) {
      if (values.otp) loginForm.resetFields(['otp']);
      setAuthError(signInIssue(err, Boolean(values.otp)));
    } finally {
      setAuthWorking(false);
    }
  }

  async function signOut() {
    await apiJson('/api/auth/logout', { method: 'POST' });
    setCurrentUser(null);
    setPayload(emptyPayload);
  }

  const overview = payload.overview;
  const pendingItems = useMemo(() => buildPendingItems(overview), [overview]);
  const targetsForIncident = (incident: IncidentRow) =>
    payload.assets.filter((item) => incident.asset_ids.includes(item.asset_id));
  const approvalTargets = selectedIncident ? targetsForIncident(selectedIncident) : [];
  const approvalPlaybooks = selectedIncident?.latest_analysis?.approval_required
    ? payload.playbooks.filter((item) => selectedIncident.latest_analysis?.recommended_playbooks.some((recommendation) => recommendation.playbook_id === item.playbook_id))
    : [];

  async function runAction(successMessage: string, action: () => Promise<unknown>, refresh = true) {
    setWorking(true);
    try {
      const result = await action();
      setNotice(successMessage);
      if (refresh) {
        // The write has succeeded. Let the dialog close immediately and refresh the page in the background.
        void refreshData().catch((refreshError) => setError(errorMessage(refreshError)));
      }
      return result;
    } catch (err) {
      setError(errorMessage(err));
      return null;
    } finally {
      setWorking(false);
    }
  }

  async function copyText(text: string, labelText = translate('content')) {
    await navigator.clipboard.writeText(text);
    setNotice(translate('copied', { v0: labelText }));
  }

  function openApprovalModal(incident: IncidentRow) {
    setSelectedIncident(incident);
    approvalForm.setFieldsValue({
      playbook_id: incident.latest_analysis?.recommended_playbooks.find((item) => item.playbook_id)?.playbook_id,
      risk_level: 'R1',
      channel_id: 'console',
      approval_group: translate('approvalGroupDefault'),
      asset_id: targetsForIncident(incident)[0]?.asset_id,
    });
    setModal('approval');
  }

  if (authChecking) return <AuthLoading label={t('checking')} />;
  if (!currentUser) {
    return <CenterLogin form={loginForm} loading={authWorking} error={authError} onIdentityChange={() => setAuthError(null)} onFinish={submitLogin} />;
  }

  if (activeSection === 'brief') {
    return <OperationsBrief
      username={currentUser.username}
      admin={currentUser.role === 'system_admin'}
      request={apiJson}
      onOpen={(section, focus) => {
        setBriefIncident(focus);
        setActiveSection(section);
        void refreshData().catch((err) => setError(errorMessage(err)));
      }}
      onLogout={signOut}
    />;
  }

  const admin = currentUser.role === 'system_admin';
  const settingsKey = admin ? 'settings' : 'license';
  const tabGroups = [
    { key: 'assets', items: [
      { key: 'assets', icon: <Server size={15} />, label: t('nav_inventory') },
      { key: 'credentials', icon: <KeyRound size={15} />, label: t('nav_credentials') },
    ] },
    { key: 'security', items: [
      { key: 'security', icon: <Shield size={15} />, label: t('identityTab') },
      { key: 'baselines', icon: <FileClock size={15} />, label: t('nav_baselines') },
      { key: 'listeners', icon: <Network size={15} />, label: t('nav_listeners') },
      { key: 'rules', icon: <ListChecks size={15} />, label: t('nav_rules') },
    ] },
    { key: 'approvals', items: [
      { key: 'approvals', icon: <CheckCircle2 size={15} />, label: t('nav_approvals') },
      { key: 'execution', icon: <SquareTerminal size={15} />, label: t('nav_execution') },
      { key: 'audit', icon: <FileClock size={15} />, label: t('nav_audit') },
    ] },
    { key: settingsKey, items: [
      ...(admin ? [
        { key: 'settings', icon: <Settings2 size={15} />, label: t('nav_preferences') },
        { key: 'users', icon: <UsersRound size={15} />, label: t('nav_users') },
        { key: 'im', icon: <Bell size={15} />, label: t('nav_im') },
        { key: 'notifications', icon: <Mail size={15} />, label: t('nav_notifications') },
      ] : []),
      { key: 'license', icon: <KeyRound size={15} />, label: t('nav_license') },
    ] },
  ];
  const tabs = tabGroups.find(({ items }) => items.some(({ key }) => key === activeSection));
  const sectionGroup = tabs?.key ?? activeSection;

  return (
    <ConfigProvider
      locale={locale}
      theme={{
        algorithm: antdTheme.darkAlgorithm,
        token: {
          borderRadius: 6,
          colorBgLayout: '#070c17',
          colorBgContainer: '#142036',
          colorBgElevated: '#0c1526',
          colorBorder: 'rgba(148, 197, 255, 0.22)',
          colorBorderSecondary: 'rgba(148, 197, 255, 0.12)',
          colorPrimary: '#70e1c1',
          colorLink: '#5bcbe1',
          colorSuccess: '#37d67a',
          colorWarning: '#ffd166',
          colorError: '#ff5d73',
          colorText: '#e8f0ff',
          colorTextSecondary: '#93a6c4',
          controlHeight: 34,
          fontSize: 14,
          fontFamily: 'Inter, PingFang SC, Microsoft YaHei, system-ui, sans-serif',
        },
      }}
    >
      <Layout className="shell">
        <Layout.Sider width={216} className="sider">
          <button type="button" className="brand" aria-label={t('nav_overview')} title={t('nav_overview')}
            onClick={() => setActiveSection('overview')}>
            <span className="brand-mark" aria-hidden="true" />
            <span className="brand-copy">
              <strong>{t('brand')}</strong>
              <small>{t('service')}</small>
            </span>
          </button>
          <Menu
            mode="inline"
            selectedKeys={[sectionGroup]}
            onClick={({ key }) => setActiveSection(key as CenterSection)}
            items={[
              { key: 'brief', icon: <ShieldCheck size={17} />, label: t('nav_brief') },
              { key: 'assets', icon: <Server size={17} />, label: t('nav_assets') },
              { key: 'collection', icon: <Database size={17} />, label: t('nav_collection') },
              { key: 'security', icon: <Shield size={17} />, label: t('nav_security') },
              { key: 'incidents', icon: <Bell size={17} />, label: t('nav_incidents') },
              { key: 'approvals', icon: <CheckCircle2 size={17} />, label: t('nav_actions') },
              { key: 'reports', icon: <ListChecks size={17} />, label: t('nav_reports') },
              { key: settingsKey, icon: <Settings2 size={17} />, label: t('nav_settings') },
            ]}
          />
        </Layout.Sider>
        <Layout>
          <Layout.Header className="header">
            <div className="header-copy">
              <Typography.Text className="header-kicker">{t('module')}</Typography.Text>
              <Typography.Title level={4}>{t('nav_' + activeSection)}</Typography.Title>
            </div>
            <div className="header-tools">
              <Space className="header-signals" wrap>
                <Badge status={overview?.license.status === 'active' ? 'success' : 'warning'} text={`${t('auth')} · ${label(statusText(), overview?.license.status)}`} />
                <Tag color="blue">{t('quota')} · {overview?.asset_summary.total ?? 0} / {overview?.asset_summary.limit ?? overview?.license.max_assets ?? '-'}</Tag>
                <Tag color="green">{t('policy')}</Tag>
              </Space>
              <Space>
                <LanguageSwitch user={currentUser.username} />
                <Tag icon={<ShieldCheck size={13} />} color={currentUser.role === 'system_admin' ? 'green' : 'gold'}>{t(currentUser.role)}</Tag>
                <Button icon={<RefreshCcw size={16} />} loading={loading} onClick={refreshData}>{t('refresh')}</Button>
                <Button icon={<LogOut size={16} />} onClick={signOut}>{t('signOut')}</Button>
              </Space>
            </div>
          </Layout.Header>
          <Layout.Content className={`content${activeSection === 'execution' ? ' content-execution' : ''}`}>
            {currentUser.role === 'operations_user' ? <Alert className="top-alert" type="info" showIcon message={translate('signedInAsAnOperator')} description={translate('manageAssetsRunInspectionsAnalyzeIncidentsAnd')} /> : null}
            {error ? <Alert className="top-alert" type="warning" showIcon closable message={translate('notice')} description={error} onClose={() => setError(null)} /> : null}
            {notice ? <Alert className="top-alert" type="success" showIcon closable message={notice} onClose={() => setNotice(null)} /> : null}
            {tabs && tabs.items.length > 1 && <Tabs className="section-tabs" activeKey={activeSection} items={tabs.items}
              onChange={(key) => setActiveSection(key as CenterSection)} />}
            {renderCenterSection({
              section: activeSection,
              briefIncident,
              payload,
              loading,
              working,
              pendingItems,
              setActiveSection,
              setModal,
              setDetail,
              copyText,
              runAction,
              refreshData,
              openApprovalModal,
              openInspection,
              role: currentUser.role,
              roleLabel: t(currentUser.role),
            })}
          </Layout.Content>
        </Layout>
      </Layout>

      <Drawer title={detail?.title} width={640} open={Boolean(detail)} onClose={() => setDetail(null)}>
        {detail?.content}
      </Drawer>

      <Modal title={translate('addAsset')} open={modal === 'asset'} confirmLoading={working} onCancel={() => setModal(null)} onOk={() => assetForm.submit()} okText={translate('save')} cancelText={translate('cancel')}>
        <Form form={assetForm} layout="vertical" onFinish={async (values) => {
          const result = await runAction(translate('assetCreated'), () => apiJson('/api/assets', postBody({ ...values, tags: splitTags(values.tags) })));
          if (!result) return;
          assetForm.resetFields();
          setModal(null);
        }}>
          <Form.Item name="hostname" label={translate('hostname')} rules={[{ required: true, message: translate('enterAHostname') }]}><Input placeholder="nginx-prod-01" /></Form.Item>
          <Form.Item name="ip" label={translate('ipAddress')} rules={[{ required: true, message: translate('enterTheIpAddress') }]}><Input placeholder="10.0.0.10" /></Form.Item>
          <Form.Item name="ssh_port" label={translate('sshPort')} initialValue={22} rules={[{ required: true, message: translate('enterTheSshPort') }]}><InputNumber min={1} max={65535} style={{ width: '100%' }} /></Form.Item>
          <Form.Item name="asset_type" label={translate('assetType')} initialValue="nginx"><Select options={assetOptions()} /></Form.Item>
          <Form.Item name="os_type" label={translate('operatingSystem')} initialValue="linux"><Input /></Form.Item>
          <Form.Item name="credential_id" label={translate('credential')}><Select allowClear options={payload.credentials.map((item) => ({ value: item.credential_id, label: `${item.name} (${item.username})` }))} /></Form.Item>
          <Form.Item name="tags" label={translate('tags')}><Input placeholder={translate('productionNginx')} /></Form.Item>
        </Form>
      </Modal>

      <Modal title={translate('newInspection')} forceRender open={modal === 'collection'} confirmLoading={working}
        onCancel={() => { collectionForm.resetFields(); setModal(null); }} onOk={() => collectionForm.submit()} okText={translate('save')} cancelText={translate('cancel')}>
        <Form form={collectionForm} layout="vertical" onFinish={async (values) => {
          const schedule = resolveCollectionSchedule(values);
          const result = await runAction(translate('inspectionCreated'), () => apiJson('/api/collection/jobs', postBody({
            name: values.name,
            asset_ids: values.asset_ids,
            template_id: values.template_id,
            schedule,
            timezone: values.timezone,
          })));
          if (!result) return;
          collectionForm.resetFields();
          setModal(null);
        }} initialValues={{ scheduleMode: 'manual', schedulePreset: '0 * * * *', timezone: 'Asia/Shanghai' }}>
          <Form.Item name="name" label={translate('taskName')} rules={[{ required: true, message: translate('enterATaskName') }]}><Input placeholder={translate('basicNginxCollection')} /></Form.Item>
          <Form.Item name="template_id" label={translate('collectionTemplate')}
            rules={[{ required: true, message: translate('selectATemplate') }]}>
            <Select options={payload.collectionTemplates.map((item) => ({
              value: item.id, label: inspectionTemplateLabel(item.id),
            }))} onChange={() => collectionForm.setFieldValue('asset_ids', [])} />
          </Form.Item>
          {templateId === 'linux_tcp_listeners' && <Alert showIcon type="info" message={t('listenerConsent')} />}
          {templateId === 'linux_file_integrity' && <Alert showIcon type="info" message={t('integrityConsent')} />}
          <Form.Item name="asset_ids" label={translate('targetAssetsLabel')}
            rules={[{ required: true, message: translate('selectAssets') }]}>
            <Select mode="multiple" disabled={!templateId} options={payload.assets
              .filter((asset) => payload.collectionTemplates.find((item) => item.id === templateId)?.target_asset_types.includes(asset.asset_type))
              .map((item) => ({ value: item.asset_id, label: `${item.hostname} (${item.ip})` }))} />
          </Form.Item>
          <Form.Item name="scheduleMode" label={translate('runMode')}>
            <Segmented block options={[
              { value: 'manual', label: translate('runManually') },
              { value: 'preset', label: translate('presetSchedule') },
              { value: 'custom', label: translate('customCron') },
            ]} />
          </Form.Item>
          {scheduleMode === 'preset' ? (
            <Form.Item name="schedulePreset" label={translate('frequency')} rules={[{ required: true, message: translate('selectAPresetSchedule') }]}>
              <Select options={collectionSchedulePresets()} />
            </Form.Item>
          ) : null}
          {scheduleMode === 'custom' ? (
            <Form.Item name="customCron" label={translate('fiveFieldCron')} rules={[{ validator: validateCronExpression }]}>
              <Input placeholder={translate('minuteHourDayMonthWeekdayEG')} />
            </Form.Item>
          ) : null}
          {scheduleMode !== 'manual' ? (
            <Form.Item name="timezone" label={translate('timeZone')} rules={[{ required: true, message: translate('selectATimeZone') }]}>
              <Select options={[
                { value: 'Asia/Shanghai', label: translate('asiaShanghaiChinaStandardTime') },
                { value: 'UTC', label: 'UTC' },
                { value: 'Asia/Tokyo', label: 'Asia/Tokyo' },
                { value: 'Europe/London', label: 'Europe/London' },
                { value: 'America/New_York', label: 'America/New_York' },
              ]} />
            </Form.Item>
          ) : null}
        </Form>
      </Modal>

      <Modal title={translate('addMessagingChannel')} open={modal === 'im'} confirmLoading={working} onCancel={() => setModal(null)} onOk={() => imForm.submit()} okText={translate('save')} cancelText={translate('cancel')}>
        <Form form={imForm} layout="vertical" initialValues={{ channel_type: 'feishu', enabled: true, locale: 'zh-CN' }} onFinish={async (values) => {
          const result = await runAction(translate('messagingChannelCreated'), () => apiJson('/api/im/channels', postBody(values)));
          if (!result) return;
          imForm.resetFields();
          setModal(null);
        }}>
          <Form.Item name="channel_type" label={translate('connectionType')} rules={[{ required: true, message: translate('selectAConnectionType') }]}>
            <Select options={[
              { value: 'feishu', label: translate('feishu') },
              { value: 'dingtalk', label: translate('dingtalk') },
              { value: 'wecom', label: translate('wecom') },
            ]} />
          </Form.Item>
          <Form.Item name="locale" label={translate('deliveryLanguage')}>
            <Select options={languageOptions} />
          </Form.Item>
          <Form.Item name="webhook_url" label={translate('webhookUrl')} rules={[{ required: true, message: translate('enterAWebhookUrl') }]}>
            <Input.Password placeholder={translate('pasteTheGroupBotWebhookUrlCenter')} />
          </Form.Item>
          <Form.Item name="signing_secret" label={translate('signingSecret')}>
            <Input.Password placeholder={translate('requiredForSignedFeishuOrDingtalkRequests')} />
          </Form.Item>
          <Form.Item name="enabled" valuePropName="checked"><Checkbox>{translate('enableChannel')}</Checkbox></Form.Item>
        </Form>
      </Modal>

      <Modal title={translate('addChatConnection')} open={modal === 'directIm'} confirmLoading={working} onCancel={() => setModal(null)} onOk={() => directImForm.submit()} okText={translate('save')} cancelText={translate('cancel')}>
        <Form form={directImForm} layout="vertical" initialValues={{ platform: 'qq', enabled: true }} onFinish={async (values) => {
          const config = values.platform === 'qq' ? { app_id: values.app_id, app_secret: values.app_secret } : {};
          const result = await runAction(translate('chatConnectionCreated'), () => apiJson('/api/im/direct-connections', postBody({ platform: values.platform, name: values.name, config, enabled: values.enabled })));
          if (!result) return;
          directImForm.resetFields();
          setModal(null);
        }}>
          <Form.Item name="platform" label={translate('platform')} rules={[{ required: true }]}><Select options={[{ value: 'qq', label: translate('officialQqBot') }, { value: 'wechat', label: translate('wechatIlinkBeta') }]} /></Form.Item>
          <Form.Item name="name" label={translate('connectionName')} rules={[{ required: true, message: translate('enterAConnectionName') }]}><Input placeholder={translate('exampleProductionOnCallQq')} /></Form.Item>
          <Form.Item noStyle shouldUpdate={(previous, current) => previous.platform !== current.platform}>
            {({ getFieldValue }) => getFieldValue('platform') === 'qq' ? <>
              <Form.Item name="app_id" label="QQ AppID" rules={[{ required: true }]}><Input.Password /></Form.Item>
              <Form.Item name="app_secret" label="QQ AppSecret" rules={[{ required: true }]}><Input.Password /></Form.Item>
            </> : <Alert showIcon type="info" message={translate('afterCreatingTheConnectionSelectStartPairing')} />}
          </Form.Item>
          <Form.Item name="enabled" valuePropName="checked"><Checkbox>{translate('enableConnection')}</Checkbox></Form.Item>
        </Form>
      </Modal>

      <Modal title={translate('generateUserPairingCode')} open={modal === 'directBinding'} confirmLoading={working} onCancel={() => setModal(null)} onOk={() => directBindingForm.submit()} okText={translate('generate')} cancelText={translate('cancel')}>
        <Form form={directBindingForm} layout="vertical" onFinish={async (values) => {
          const result = await runAction(translate('pairingCodeGeneratedAskTheUserTo'), () => apiJson('/api/im/direct-bindings', postBody(values)));
          if (!result) return;
          directBindingForm.resetFields();
          setModal(null);
          setDetail({ title: translate('oneTimePairingCode'), content: <Typography.Paragraph copyable={{ text: String((result as { bind_code?: string }).bind_code ?? '') }}>{translate('askTheUserToSendThisIn')} {(result as { bind_code?: string }).bind_code}</Typography.Paragraph> });
        }}>
          <Form.Item name="connection_id" label={translate('chatConnections')} rules={[{ required: true }]}><Select options={payload.directIMConnections.map((item) => ({ value: item.connection_id, label: `${item.name}（${item.platform === 'qq' ? 'QQ' : translate('wechat')}）` }))} /></Form.Item>
          <Form.Item name="user_id" label={translate('wardfinchUser')} rules={[{ required: true }]}><Select options={payload.users.filter((item) => item.is_active).map((item) => ({ value: item.id, label: `${item.username}（${item.role === 'system_admin' ? translate('administrator') : translate('operator')}）` }))} /></Form.Item>
        </Form>
      </Modal>

      <Modal title={translate('requestApproval')} open={modal === 'approval'} confirmLoading={working} onCancel={() => setModal(null)} onOk={() => approvalForm.submit()} okText={translate('submit')} cancelText={translate('cancel')}>
        <Form form={approvalForm} layout="vertical" onFinish={(values) => {
          const body = { playbook_id: values.playbook_id, risk_level: 'R1', channel_id: values.channel_id, approval_group: values.approval_group, params: { asset_id: values.asset_id } };
          return runAction(translate('approvalRequested'), () => apiJson(`/api/incidents/${selectedIncident?.incident_id}/approval-requests`, postBody(body))).then((result) => {
            if (!result) return;
            approvalForm.resetFields();
            setModal(null);
          });
        }}>
          <Form.Item label={translate('incident')}><Input value={selectedIncident?.title} disabled /></Form.Item>
          <Form.Item name="playbook_id" label={translate('playbooks')} rules={[{ required: true, message: translate('selectAPlaybookRecommendedByAi') }]}>
            <Select options={approvalPlaybooks.map((item) => ({ value: item.playbook_id, label: `${playbookName(item)} · ${item.risk_label} · ${playbookAuditCategory(item)}` }))} />
          </Form.Item>
          <Form.Item noStyle shouldUpdate={(previous, current) => previous.playbook_id !== current.playbook_id}>
            {({ getFieldValue }) => renderPlaybookSafetyNote(payload.playbooks.find((item) => item.playbook_id === getFieldValue('playbook_id')))}
          </Form.Item>
          <Form.Item name="asset_id" label={translate('targetAssetsLabel')} rules={[{ required: true, message: translate('selectAssets') }]}><Select options={approvalTargets.map((item) => ({ value: item.asset_id, label: `${item.hostname} (${item.ip})` }))} /></Form.Item>
          <Form.Item name="channel_id" label={translate('approvalChannel')} rules={[{ required: true, message: translate('selectAnApprovalChannel') }]}><Select options={buildChannelOptions(payload.imChannels)} /></Form.Item>
          <Form.Item name="approval_group" label={translate('approvalGroup')} rules={[{ required: true }]}><Input /></Form.Item>
        </Form>
      </Modal>

      <Modal title={translate('activateLicense')} open={modal === 'license'} confirmLoading={working} onCancel={() => setModal(null)} onOk={() => licenseForm.submit()} okText={translate('activate')} cancelText={translate('cancel')}>
        <Form form={licenseForm} layout="vertical" initialValues={{ center_version: '0.1.0', asset_count: payload.assets.length }} onFinish={async (values) => {
          const result = await runAction(translate('licenseActivated'), () => apiJson('/api/license/activate-key', postBody(values)));
          if (!result) return;
          licenseForm.resetFields();
          setModal(null);
        }}>
          <Form.Item name="license_key" label={translate('licenseKey')} rules={[{ required: true, message: translate('enterALicenseKey') }]}><Input.Password /></Form.Item>
          <Form.Item name="machine_fingerprint_hash" label={translate('machineIdentifier')} rules={[{ required: true, message: translate('enterAStableIdentifierSuchAsA') }]}><Input placeholder={translate('exampleSmartopsCenter01')} /></Form.Item>
          <Form.Item name="center_version" label={translate('centerVersion')} rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="asset_count" label={translate('assetCount')}><Input type="number" /></Form.Item>
        </Form>
      </Modal>
    </ConfigProvider>
  );
}

type RenderContext = {
  section: CenterSection;
  briefIncident?: BriefIncident;
  payload: CenterPayload;
  loading: boolean;
  working: boolean;
  pendingItems: PendingItem[];
  setActiveSection: (section: CenterSection) => void;
  setModal: (modal: ModalKey) => void;
  setDetail: (detail: { title: string; content: React.ReactNode }) => void;
  copyText: (text: string, labelText?: string) => Promise<void>;
  runAction: (successMessage: string, action: () => Promise<unknown>, refresh?: boolean) => Promise<unknown>;
  refreshData: () => Promise<void>;
  openApprovalModal: (incident: IncidentRow) => void;
  openInspection: (templateId: string, assetId?: string) => void;
  role: AuthUser['role'];
  roleLabel: string;
};

function renderCenterSection(ctx: RenderContext) {
  const { section, payload, loading } = ctx;
  const overview = payload.overview;
  const highRisk = overview?.incident_summary.by_severity.high ?? 0;
  const pendingApproval = overview?.approval_summary.pending ?? 0;
  const failedActions = overview?.action_summary.failed ?? 0;
  const focusCount = highRisk + pendingApproval + failedActions;
  const assetTotal = overview?.asset_summary.total ?? 0;
  const assetLimit = overview?.asset_summary.limit ?? overview?.license.max_assets ?? 0;
  const assetPercent = assetLimit > 0 ? Math.min(100, Math.round((assetTotal / assetLimit) * 100)) : 0;
  switch (section) {
    case 'assets':
      return renderAssetSection(ctx);
    case 'credentials':
      return renderCredentialSection(ctx);
    case 'collection':
      return renderCollection(ctx);
    case 'execution':
      return renderExecutionCenter(ctx);
    case 'listeners':
      return <ListenerScope request={apiJson} assets={payload.assets} loading={loading}
        onInspect={() => ctx.setActiveSection('collection')}
        onCreate={(id) => ctx.openInspection('linux_tcp_listeners', id)} />;
    case 'rules':
      return <RuleInventory request={apiJson} loading={loading} onCreate={ctx.openInspection} onOpen={ctx.setActiveSection} />;
    case 'security':
    case 'baselines':
      return <SecurityCenter runAction={ctx.runAction} baselines={section === 'baselines'} request={apiJson} assets={payload.assets} incidents={payload.incidents}
        canReview={ctx.role === 'system_admin'} onCreateBaseline={(id) => ctx.openInspection('linux_file_integrity', id)}
        loading={loading} onOpen={ctx.setActiveSection} />;
    case 'incidents':
      return renderIncidentSection(ctx);
    case 'approvals':
      return renderApprovalSection(ctx);
    case 'reports':
      return <WeeklyReports reports={ctx.payload.weeklyReports} loading={ctx.loading} working={ctx.working}
        request={apiJson} runAction={ctx.runAction} generate={() => apiJson('/api/reports/weekly/run', postBody({}))} />;
    case 'im':
      return renderIMChannels(ctx);
    case 'notifications':
      return renderNotificationSettings(ctx);
    case 'license':
      return renderLicense(ctx);
    case 'users':
      return renderUserManagement(ctx);
    case 'settings':
      return renderSystemSettings(ctx);
    case 'audit':
      return renderAudit(ctx);
    case 'overview':
    default:
      return (
        <>
          <CommandHero
            successRate={overview?.action_summary.success_rate ?? 0}
            focusCount={focusCount}
            assetPercent={assetPercent}
            assetTotal={assetTotal}
            assetLimit={assetLimit}
            onOpenIncidents={() => ctx.setActiveSection('incidents')}
            onOpenApprovals={() => ctx.setActiveSection('approvals')}
            onOpenCollection={() => ctx.setActiveSection('collection')}
          />
          <div className="summary-grid center-summary">
            <MetricCard
              title={translate('licenseStatus')}
              value={label(statusText(), overview?.license.status)}
              hint={overview?.license.reason ?? translate('waitingForLicenseStatus')}
              tone={overview?.license.status === 'active' ? 'success' : 'warning'}
              loading={loading}
              onClick={() => ctx.setActiveSection('license')}
            />
            <MetricCard
              title={translate('assetUsage')}
              value={overview?.asset_summary.total ?? 0}
              suffix={`/ ${overview?.asset_summary.limit ?? '-'}`}
              hint={translate('types', { v0: formatCountMap(overview?.asset_summary.by_type, assetTypeText()) })}
              tone="primary"
              loading={loading}
              onClick={() => ctx.setActiveSection('assets')}
            />
            <MetricCard
              title={translate('collectionHealth')}
              value={overview?.collection_summary.health_percent ?? 0}
              suffix="%"
              hint={translate('failedCollections', { v0: overview?.collection_summary.failed_runs ?? 0 })}
              tone={(overview?.collection_summary.failed_runs ?? 0) > 0 ? 'warning' : 'success'}
              loading={loading}
              onClick={() => ctx.setActiveSection('collection')}
            />
            <MetricCard
              title={translate('openIncidents')}
              value={overview?.incident_summary.open ?? 0}
              hint={translate('highRisk', { v0: overview?.incident_summary.by_severity.high ?? 0 })}
              tone={(overview?.incident_summary.open ?? 0) > 0 ? 'danger' : 'neutral'}
              loading={loading}
              onClick={() => ctx.setActiveSection('incidents')}
            />
            <MetricCard
              title={translate('pendingApproval')}
              value={overview?.approval_summary.pending ?? 0}
              hint={translate('humanApprovalKeepsActionsUnderControl')}
              tone={(overview?.approval_summary.pending ?? 0) > 0 ? 'warning' : 'neutral'}
              loading={loading}
              onClick={() => ctx.setActiveSection('approvals')}
            />
            <MetricCard
              title={translate('executionSuccessRate')}
              value={overview?.action_summary.success_rate ?? 0}
              suffix="%"
              hint={translate('failedActions', { v0: overview?.action_summary.failed ?? 0 })}
              tone={(overview?.action_summary.failed ?? 0) > 0 ? 'warning' : 'success'}
              loading={loading}
              onClick={() => ctx.setActiveSection('approvals')}
            />
          </div>
          <section className="workbench">
            <Card title={translate('operationsWorkflow')} size="small" loading={loading}>
              <div className="loop-grid">
                {loopLabels().map(([key, text]) => (
                  <button className="loop-step as-button" key={key} onClick={() => ctx.setActiveSection(loopTarget(key))}>
                    <span>{text}</span>
                    <strong>{overview?.loop_summary[key] ?? 0}</strong>
                  </button>
                ))}
              </div>
            </Card>
            <Card title={translate('toDoList')} size="small" loading={loading}>
              <div className="pending-list">
                {ctx.pendingItems.map((item) => (
                  <button className="pending-row as-button" key={item.label} onClick={() => ctx.setActiveSection(item.section)}>
                    <span>{item.label}</span>
                    <Tag color={item.color}>{item.value}</Tag>
                  </button>
                ))}
              </div>
            </Card>
          </section>
          <section className="workbench">
            <Card title={translate('assetsAndInspections')} size="small" loading={loading} extra={<Button size="small" onClick={() => ctx.setActiveSection('collection')}>{translate('viewInspections')}</Button>}>
              <Space direction="vertical" className="full-width" size={14}>
                <Progress percent={overview?.collection_summary.health_percent ?? 0} size="small" />
                <div className="metric-strip">
                  <span>{translate('collectionRuns')}{overview?.collection_summary.total_runs ?? 0}</span>
                  <span>{translate('failedCollectionsLabel')}{overview?.collection_summary.failed_runs ?? 0}</span>
                  <span>{translate('assetTypes')}{formatCountMap(overview?.asset_summary.by_type, assetTypeText())}</span>
                </div>
              </Space>
            </Card>
            {renderRecentItems(ctx)}
          </section>
        </>
      );
  }
}

function renderAssetSection(ctx: RenderContext) {
  return <AssetManagement
    assets={ctx.payload.assets}
    credentials={ctx.payload.credentials}
    collectionJobs={ctx.payload.collectionJobs}
    collectionRuns={ctx.payload.collectionRuns}
    incidents={ctx.payload.incidents}
    approvals={ctx.payload.approvals}
    actionRuns={ctx.payload.actionRuns}
    role={ctx.role}
    loading={ctx.loading}
    working={ctx.working}
    request={apiJson}
    runAction={ctx.runAction}
    copyText={ctx.copyText}
  />;
}

function renderCredentialSection(ctx: RenderContext) {
  return <CredentialManagement
    credentials={ctx.payload.credentials}
    role={ctx.role}
    loading={ctx.loading}
    working={ctx.working}
    request={apiJson}
    runAction={ctx.runAction}
    copyText={ctx.copyText}
  />;
}

function renderCollection(ctx: RenderContext) {
  return <InspectionManagement
    jobs={ctx.payload.collectionJobs}
    runs={ctx.payload.collectionRuns}
    templates={ctx.payload.collectionTemplates}
    healthPercent={ctx.payload.overview?.collection_summary.health_percent ?? 0}
    role={ctx.role}
    loading={ctx.loading}
    working={ctx.working}
    onCreate={() => ctx.setModal('collection')}
    request={apiJson}
    runAction={ctx.runAction}
  />;
}

function renderExecutionCenter(ctx: RenderContext) {
  return <ExecutionCenter assets={ctx.payload.assets} approvals={ctx.payload.approvals} actionRuns={ctx.payload.actionRuns} role={ctx.role} loading={ctx.loading} request={apiJson} onCreated={ctx.refreshData} />;
}

function renderIncidentSection(ctx: RenderContext) {
  return <EventCenter
    focus={ctx.briefIncident}
    incidents={ctx.payload.incidents}
    openCount={ctx.payload.overview?.incident_summary.open ?? 0}
    highCount={ctx.payload.overview?.incident_summary.by_severity.high ?? 0}
    aiCount={ctx.payload.overview?.loop_summary.ai_analyses ?? 0}
    role={ctx.role}
    loading={ctx.loading}
    working={ctx.working}
    request={apiJson}
    runAction={ctx.runAction}
    onCreateApproval={ctx.openApprovalModal}
  />;
}

function renderApprovalSection(ctx: RenderContext) {
  return <ApprovalCenter
    approvals={ctx.payload.approvals}
    actionRuns={ctx.payload.actionRuns}
    pendingCount={ctx.payload.overview?.approval_summary.pending ?? 0}
    successRate={ctx.payload.overview?.action_summary.success_rate ?? 0}
    role={ctx.role}
    loading={ctx.loading}
    working={ctx.working}
    request={apiJson}
    runAction={ctx.runAction}
  />;
}

function renderIMChannels(ctx: RenderContext) {
  return <MessageIntegration connections={ctx.payload.directIMConnections} bindings={ctx.payload.directIMBindings} channels={ctx.payload.imChannels} loading={ctx.loading} working={ctx.working} canManage={ctx.role === 'system_admin'} request={apiJson} runAction={ctx.runAction} setModal={ctx.setModal} setDetail={ctx.setDetail} formatTime={formatTime} />;
}

function renderLicense(ctx: RenderContext) {
  const { payload, loading, working } = ctx;
  const canManage = ctx.role === 'system_admin';
  const license = payload.overview?.license;
  return (
    <>
      <PageActions>
        {canManage ? <Button type="primary" onClick={() => ctx.setModal('license')}>{translate('activateLicense')}</Button> : null}
        {canManage ? <Button loading={working} onClick={() => ctx.runAction(translate('heartbeatSent'), () => apiJson('/api/license/heartbeat', postBody({})))}>{translate('sendHeartbeat')}</Button> : null}
        <Button onClick={() => ctx.copyText(JSON.stringify(license ?? {}, null, 2), translate('licenseDetails'))}>{translate('copyLicenseDetails')}</Button>
      </PageActions>
      <div className="summary-grid">
        <Card size="small" loading={loading}><Statistic title={translate('licenseStatus')} value={label(statusText(), license?.status)} /></Card>
        <Card size="small" loading={loading}><Statistic title={translate('assetQuota')} value={payload.overview?.asset_summary.limit ?? license?.max_assets ?? 0} /></Card>
        <Card size="small" loading={loading}><Statistic title={translate('assetsUsed')} value={payload.assets.length} /></Card>
        <Card size="small" loading={loading}><Statistic title={translate('lastHeartbeat')} value={formatTime(license?.last_heartbeat_at)} /></Card>
      </div>
      <section className="single-panel">
        <Card title={translate('licensedCapabilities')} size="small" loading={loading}>
          <Descriptions size="small" column={1}>
            <Descriptions.Item label={translate('status')}>{label(statusText(), license?.status)}</Descriptions.Item>
            <Descriptions.Item label={translate('reason')}>{license?.reason ?? '-'}</Descriptions.Item>
            <Descriptions.Item label={translate('features')}>{tagList(license?.enabled_features ?? [], featureText())}</Descriptions.Item>
            <Descriptions.Item label={translate('modes')}>{tagList(license?.allowed_modes ?? [], featureText())}</Descriptions.Item>
          </Descriptions>
        </Card>
      </section>
    </>
  );
}

function renderSystemSettings(ctx: RenderContext) {
  return <SystemSettings
    config={ctx.payload.aiConfig}
    role={ctx.role}
    roleLabel={ctx.roleLabel}
    working={ctx.working}
    request={apiJson}
    runAction={ctx.runAction}
  />;
}

function renderAudit(ctx: RenderContext) {
  return <OperationHistory request={apiJson} />;
}

function renderNotificationSettings(ctx: RenderContext) {
  return <NotificationSettings role={ctx.role} working={ctx.working} request={apiJson} runAction={ctx.runAction} />;
}

function renderUserManagement(ctx: RenderContext) {
  return <UserManagement role={ctx.role} working={ctx.working} request={apiJson} runAction={ctx.runAction} />;
}

function renderRecentItems(ctx: RenderContext) {
  const items = ctx.payload.overview?.recent_items ?? [];
  return (
    <Card title={translate('recentOperations')} size="small" loading={ctx.loading}>
      <Table
        rowKey="id"
        size="small"
        pagination={false}
        dataSource={items}
        columns={[
          { title: translate('typeLabel'), dataIndex: 'type', render: (value: string) => value === 'incident' ? translate('incident') : value },
          { title: translate('title'), dataIndex: 'title' },
          { title: translate('severity'), dataIndex: 'severity', render: (value: string) => <Tag color={severityColor(value)}>{label(severityText(), value)}</Tag> },
          { title: translate('status'), dataIndex: 'status', render: (value: string) => <Tag color={statusColor(value)}>{label(statusText(), value)}</Tag> },
          {
            title: translate('aiSummary'),
            dataIndex: 'ai_summary',
            render: (value: string | null) => value ? <Typography.Text ellipsis={{ tooltip: value }} className="table-summary">{value}</Typography.Text> : '-',
          },
          { title: translate('approval'), dataIndex: 'approval_status', render: (value: string | null) => value ? <Tag color={statusColor(value)}>{label(statusText(), value)}</Tag> : '-' },
          { title: 'Playbook', dataIndex: 'playbook_id', render: (value: string | null) => value || '-' },
          { title: translate('execution'), dataIndex: 'action_status', render: (value: string | null) => value ? <Tag color={statusColor(value)}>{label(statusText(), value)}</Tag> : '-' },
          { title: translate('verification'), dataIndex: 'verification_status', render: (value: string | null, row: RecentItem) => value ? <Tag color={statusColor(value)}>{row.verification_summary || label(statusText(), value)}</Tag> : '-' },
          { title: translate('actions'), render: (_, row: RecentItem) => <Button size="small" onClick={() => ctx.setDetail({ title: row.title, content: <JsonView data={row} /> })}>{translate('viewDetails')}</Button> },
        ]}
      />
    </Card>
  );
}

function PageActions({ children }: { children: React.ReactNode }) {
  return <div className="page-actions"><Space wrap>{children}</Space></div>;
}

function JsonView({ data }: { data: unknown }) {
  return <pre className="code-block">{JSON.stringify(data, null, 2)}</pre>;
}

async function fetchItems<T>(url: string): Promise<T[]> {
  const payload = await apiJson<{ items: T[] }>(url);
  return payload.items;
}

async function loadInitialData<T>(label: string, endpoint: string, request: () => Promise<T>, fallback: T, failures: string[]): Promise<T> {
  let attempts = 0;
  while (true) {
    try {
      return await request();
    } catch (err) {
      if (!isTransientLoadFailure(err) || attempts >= INITIAL_LOAD_RETRY_DELAYS_MS.length) {
        const retrySummary = attempts > 0 ? translate('automaticRetries', { v0: attempts }) : '';
        failures.push(`${label}（${endpoint}）：${errorMessage(err)}${retrySummary}`);
        return fallback;
      }
      await waitForInitialLoadRetry(INITIAL_LOAD_RETRY_DELAYS_MS[attempts]);
      attempts += 1;
    }
  }
}

class ApiError extends Error {
  constructor(readonly status: number, message: string) { super(message); }
}

function isTransientLoadFailure(err: unknown) {
  if (err instanceof TypeError) return true;
  return err instanceof ApiError && [502, 503, 504].includes(err.status);
}

function waitForInitialLoadRetry(delayMs: number) {
  return new Promise<void>((resolve) => window.setTimeout(resolve, delayMs));
}

async function apiJson<T>(url: string, options?: RequestInit): Promise<T> {
  const response = await fetch(url, options);
  if (!response.ok) {
    let detail = translate('requestFailed', { v0: response.status });
    try {
      const body = await response.json();
      detail = String(body.detail || detail);
    } catch {
      // Keep status-based detail.
    }
    if (response.status === 401 && url !== '/api/auth/login') window.dispatchEvent(new Event('smartops-auth-expired'));
    throw new ApiError(response.status, toCustomerError(detail, response.status));
  }
  if (response.status === 204) return undefined as T;
  try {
    return (await response.json()) as T;
  } catch (reason) {
    if (options?.signal?.aborted) throw reason;
    // A proxy may return an HTML error with HTTP 200. JSON parse errors
    // can include a fragment of that page and must stay off the console UI.
    throw new ApiError(502, httpFailureDiagnostic(502));
  }
}

function postBody(body: unknown): RequestInit {
  return { method: "POST", headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
}

function buildPendingItems(data: OverviewData | null): PendingItem[] {
  return [
    { label: translate('highRiskIncidents'), value: data?.incident_summary.by_severity.high ?? 0, color: 'red', section: 'incidents' },
    { label: translate('awaitingApproval'), value: data?.approval_summary.pending ?? 0, color: 'gold', section: 'approvals' },
    { label: translate('collectionFailed'), value: data?.collection_summary.failed_runs ?? 0, color: 'orange', section: 'collection' },
    { label: translate('executionFailed'), value: data?.action_summary.failed ?? 0, color: 'volcano', section: 'approvals' },
  ];
}

function loopTarget(key: keyof OverviewData['loop_summary']): CenterSection {
  if (key === 'collection_runs') return 'collection';
  if (key === 'detected_incidents' || key === 'ai_analyses') return 'incidents';
  if (key === 'pending_approvals' || key === 'executed_actions' || key === 'verified_actions') return 'approvals';
  return 'audit';
}

function defaultPlaybookForIncident(incident: IncidentRow) {
  if (incident.title.toLowerCase().includes('caddy')) return 'caddy_reload';
  return 'nginx_reload';
}

function playbookName(playbook: PlaybookOptionRow) {
  return playbookText()[playbook.playbook_id] ?? playbook.name;
}

function playbookAuditCategory(playbook: PlaybookOptionRow) {
  return auditCategoryText()[playbook.audit_category] ?? playbook.audit_category;
}

function renderPlaybookSafetyNote(playbook?: PlaybookOptionRow) {
  if (!playbook) return null;
  return (
    <Alert
      className="playbook-safety-note"
      type={playbook.is_read_only ? 'info' : 'warning'}
      showIcon
      message={`${playbookName(playbook)}：${playbook.safety_summary}`}
      description={
        <Space wrap size={6}>
          <Tag color="blue">{translate('riskLevelPrefix')}{playbook.risk_label}</Tag>
          <Tag color={playbook.requires_approval ? 'gold' : 'green'}>{playbook.requires_approval ? translate('approvalRequired') : translate('noApprovalNeeded')}</Tag>
          <Tag color={playbook.is_read_only ? 'cyan' : 'volcano'}>{playbook.is_read_only ? translate('readOnlyVerification') : translate('changesTheTarget')}</Tag>
          <Tag color="blue">{translate('auditCategory')}{playbookAuditCategory(playbook)}</Tag>
        </Space>
      }
    />
  );
}

function splitTags(value?: string) {
  if (!value) return [];
  return String(value).split(/[,，]/).map((item) => item.trim()).filter(Boolean);
}

function resolveCollectionSchedule(values: CollectionScheduleFormValues) {
  if (values.scheduleMode === 'manual') return 'manual';
  if (values.scheduleMode === 'preset') return values.schedulePreset || '0 * * * *';
  return values.customCron?.trim() || 'manual';
}

function validateCronExpression(_: unknown, value?: string) {
  const fields = value?.trim().split(/\s+/) ?? [];
  const cronField = /^[\dA-Za-z*\/?,#-]+$/;
  if (fields.length !== 5 || fields.some((field) => !cronField.test(field))) {
    return Promise.reject(new Error(translate('invalidFiveFieldCronExpression')));
  }
  return Promise.resolve();
}

function assetOptions() {
  return Object.entries(assetTypeText()).map(([value, labelText]) => ({ value, label: labelText }));
}

function buildChannelOptions(channels: IMChannelRow[]) {
  return [
    { value: 'console', label: translate('consoleApproval') },
    ...channels
      .filter((channel) => channel.enabled)
      .map((channel) => ({
        value: channel.channel_id,
        label: `${channelTypeText()[channel.channel_type]} · ${channel.channel_id}`,
      })),
  ];
}

function countRows(value?: CountMap) {
  return Object.entries(value ?? {}).map(([name, count]) => ({ name, count }));
}

function formatCountMap(value?: CountMap, map?: Record<string, string>) {
  if (!value || Object.keys(value).length === 0) return translate('unavailable');
  return Object.entries(value).map(([key, count]) => `${map ? label(map, key) : key} ${count}`).join('，');
}

function label(map: Record<string, string>, value?: string | null) {
  if (!value) return translate('unknown');
  return map[value] ?? value;
}

function formatTime(value?: string | null) {
  return formatChinaTime(value);
}

function tagList(values: string[], map: Record<string, string>) {
  if (values.length === 0) return '-';
  return <Space wrap>{values.map((item) => <Tag key={item}>{label(map, item)}</Tag>)}</Space>;
}

function errorMessage(err: unknown) {
  if (err instanceof TypeError && /failed to fetch|networkerror|load failed/i.test(err.message)) {
    return translate('unableToConnectToCenterCheckIts');
  }
  return err instanceof Error ? err.message : translate('theOperationFailedWithoutARecognizedError');
}

function AuthLoading({ label: labelText }: { label: string }) {
  return <div className="auth-shell"><div className="auth-loading"><span className="brand-mark" aria-hidden="true" /><Typography.Text>{labelText}</Typography.Text></div></div>;
}

function CenterLogin({ form, loading, error, onIdentityChange, onFinish }: {
  form: FormInstance<LoginValues>;
  loading: boolean;
  error: SignInIssue | null;
  onIdentityChange: () => void;
  onFinish: (values: LoginValues) => void;
}) {
  const { t, locale } = useLanguage();
  const needsCode = error === 'signInCodeRequired' || error === 'signInCodeDenied';
  return (
    <ConfigProvider locale={locale} theme={{
      algorithm: antdTheme.darkAlgorithm,
      token: {
        borderRadius: 8, controlHeight: 42, colorPrimary: '#70e1c1', colorBgContainer: '#0f1d22',
        colorText: '#edf8f6', fontFamily: 'Inter, PingFang SC, Microsoft YaHei, system-ui, sans-serif',
      },
    }}>
      <main className="auth-shell">
        <section className="auth-panel" aria-labelledby="sign-in">
          <div className="auth-cover">
            <div className="auth-brand">
              <span className="brand-mark" aria-hidden="true" />
              <div><strong>{t('brand')}</strong><small>{t('service')}</small></div>
            </div>
            <p>{t('tagline')}</p>
          </div>
          <div className="auth-content">
            <div className="auth-locale"><LanguageSwitch /></div>
            <div className="auth-heading">
              <Typography.Title id="sign-in" level={1}>{t('signInTitle')}</Typography.Title>
              <Typography.Text type="secondary">{t('signInHint')}</Typography.Text>
            </div>
            {error && <Alert type={error === 'signInCodeRequired' ? 'info' : 'error'} showIcon message={t(error)} />}
            <Form form={form} layout="vertical" requiredMark={false} onFinish={onFinish}
              disabled={loading} onValuesChange={(change) => {
                if ('username' in change || 'password' in change) onIdentityChange();
              }}>
              <Form.Item name="username" label={t('username')} rules={[{ required: true, message: t('usernameHint') }]}>
                <Input autoComplete="username" placeholder={t('usernameHint')} />
              </Form.Item>
              <Form.Item name="password" label={t('password')} rules={[{ required: true, message: t('passwordHint') }]}>
                <Input.Password autoComplete="current-password" placeholder={t('passwordHint')} />
              </Form.Item>
              {needsCode && (
                <Form.Item name="otp" label={t('authenticatorCode')} preserve={false}
                  rules={[{ required: true, pattern: /^[0-9]{6}$/, message: t('authenticatorHint') }]}>
                  <Input autoComplete="one-time-code" inputMode="numeric" maxLength={6} autoFocus
                    placeholder={t('authenticatorHint')} />
                </Form.Item>
              )}
              <Button type="primary" htmlType="submit" loading={loading} block>{t('signIn')}</Button>
            </Form>
            <details className="auth-help">
              <summary>{t('signInHelp')}</summary>
              <p>{t('signInFooter')}</p>
            </details>
          </div>
        </section>
      </main>
    </ConfigProvider>
  );
}

function toCustomerError(detail: string, status: number) {
  if (/当前证据正在|当前证据已有|本轮诊断|诊断暂不可用|分析依据已变化|分析任务已失效|事件已关闭，无法继续分析|刷新后重新分析/.test(detail)) return translate('analysisChanged');
  if (/AI 未提供有效摘要|分析数据未通过安全检查/.test(detail)) return translate('analysisInvalid');
  if (detail.includes('复核状态或证据已变化')) return translate('riskChanged');
  if (detail.includes('记录风险复核')) return translate('riskDenied');
  if (detail.includes('Cloud 托管 AI 任务规划接口版本')) return translate('planningVersion');
  if (detail.includes('Cloud 托管 AI 任务规划授权失败')) return translate('planningAccess');
  if (/Cloud 托管 AI 任务规划|Cloud 返回的 AI 任务规划|AI 返回的任务规划/.test(detail)) return translate('planningFailed');
  if (detail.includes('任务参数未通过受控 Playbook 校验')) return translate('playbookCheck');
  if (/巡检目标已变化|专项巡检范围已变化|巡检对象已变更/.test(detail)) return translate('hostScopeChanged');
  if (detail.includes('巡检仅支持不重复的 Linux 主机')) return translate('needsLinux');
  if (detail.includes('云端已拒绝当前安装授权')) return translate('heartbeatDenied');
  if (detail.includes('AI provider is not configured')) return translate('contactYourWardfinchCloudAdministratorToEnable');
  if (detail.includes('asset has no SSH credential')) return translate('linkAValidSshCredentialInThe');
  if (detail.includes('凭据已绑定资产，无法删除')) return translate('removeAllBindingsInEachAssetS');
  if (detail.includes('该资产协议已经存在默认凭据')) return translate('keepTheDefaultCredentialForThisProtocol');
  if (detail.includes('SSH credential not found')) return translate('sshCredentialNotFoundCheckWhetherThe');
  if (detail.includes('SSH command failed')) return translate('sshActionFailed', { v0: translate('checkHostConnectivityPortAndCredentials') });
  if (detail.includes('license does not allow')) return translate('theLicenseDoesNotAllowThisAction');
  if (detail.includes('asset limit exceeded')) return translate('assetQuotaReachedRemoveUnusedAssetsOr');
  if (detail.includes('license missing')) return translate('activateTheLicenseBeforeContinuing');
  if (detail.includes('license key not found')) return translate('invalidLicenseKeyCopyAValidKey');
  if (detail.includes('license is not active')) return translate('enableTheLicenseInWardfinchCloudBefore');
  if (detail.includes('asset count exceeds license limit')) return translate('assetQuotaExceededReduceTheAssetCount');
  if (detail.includes('cloud activation failed')) return translate('cannotReachWardfinchCloudCheckTheInternal');
  if (detail.includes('approval request not found')) return translate('thisRequestIsMissingOrHasAlready');
  if (detail.includes('资产仍被巡检任务引用')) return translate('assetHasJobs');
  if (detail.includes('资产仍关联事件记录')) return translate('assetHasIncidents');
  if (detail.includes('资产仍关联审批或执行记录')) return translate('assetHasActions');
  if (detail.includes('资产仍关联巡检日志')) return translate('assetHasLogs');
  if (/资产仍关联登录探测记录|资产存在关联记录/.test(detail)) return translate('assetHasReferences');
  return httpFailureDiagnostic(status);
}

function httpFailureDiagnostic(status: number) {
  if (status === 400) return translate('error400InvalidRequestCheckRequiredFieldsFormats');
  if (status === 401) return translate('error401YourSessionExpiredOrYourAccount');
  if (status === 403) return translate('error403InsufficientPermissionsContactYourAdministratorTo');
  if (status === 404) return translate('error404TheItemMayHaveBeenDeleted');
  if (status === 409) return translate('error409TheItemChangedOrIsIn');
  if (status === 422) return translate('error422ValidationFailedCheckRequiredFieldsAnd');
  if (status === 429) return translate('error429TooManyRequestsWaitBeforeResubmitting');
  if (status === 500) return translate('error500InternalCenterErrorCheckTheBackend');
  if (status === 502) return translate('error502UpstreamErrorCheckTheCenterLogs');
  if (status === 503) return translate('error503CenterIsUnavailableTryAgainLater');
  if (status >= 500) return translate('serverErrorCheckTheCenterLogsBefore', { v0: status });
  return translate('requestFailedRefreshAndRetryRecordThe', { v0: status });
}

ReactDOM.createRoot(document.getElementById('root')!).render(<App />);
