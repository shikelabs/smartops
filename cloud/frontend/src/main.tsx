import { apiJson } from './api';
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
  Space,
  Statistic,
  Table,
  Tag,
  theme as antdTheme,
  Tooltip,
  Typography,
} from 'antd';
import { LanguageSwitch, signedIn, useLanguage, translate } from './i18n';
import type { FormInstance } from 'antd';
import { BarChart3, Bot, Boxes, Building2, ClipboardCopy, FileKey2, LogOut, PackageCheck, Plus, RadioTower, RefreshCcw, ScrollText, ShieldCheck, SlidersHorizontal } from 'lucide-react';
import { LicenseModelAccess, ModelManagement } from './ModelManagement';
import { ModelGateway } from './ModelGateway';
import { formatChinaTime } from './time';
import './styles.css';

type CountMap = Record<string, number>;
type CloudSection = 'overview' | 'customers' | 'licenses' | 'installations' | 'models' | 'gateway' | 'packages' | 'audit';
type AuthUser = { username: string; role: 'cloud_admin'; role_label: string };

type CloudOverview = {
  license_count: number;
  installation_count: number;
  active_installation_count: number;
  heartbeat_count: number;
  license_summary: { total: number; by_status: CountMap; total_asset_limit: number };
  installation_summary: { total: number; active: number; by_version: CountMap; by_license_status: CountMap };
  heartbeat_summary: { total: number; active: number; late: number; by_status: CountMap };
  asset_usage_summary: { used_assets: number; max_assets: number; usage_percent: number };
  recent_audit_items: Array<{ audit_id: number; event_type: string; payload: Record<string, unknown>; created_at: string | null }>;
};

type LicenseRow = {
  license_id: string;
  customer_id: string;
  partner_id: string;
  max_assets: number;
  status: string;
  expires_at: string | null;
};

type InstallationRow = {
  installation_id: string;
  customer_id: string;
  partner_id: string;
  center_version: string;
  asset_count: number;
  heartbeat_status: string;
  last_heartbeat_at: string | null;
};

type CustomerRow = {
  customer_id: string;
  partner_id: string;
  license_count: number;
  max_assets: number;
  status: string;
};

type CloudPayload = {
  dashboard: CloudOverview;
  licenses: LicenseRow[];
  installations: InstallationRow[];
};

const emptyCloudOverview: CloudOverview = {
  license_count: 0,
  installation_count: 0,
  active_installation_count: 0,
  heartbeat_count: 0,
  license_summary: { total: 0, by_status: {}, total_asset_limit: 0 },
  installation_summary: { total: 0, active: 0, by_version: {}, by_license_status: {} },
  heartbeat_summary: { total: 0, active: 0, late: 0, by_status: {} },
  asset_usage_summary: { used_assets: 0, max_assets: 0, usage_percent: 0 },
  recent_audit_items: [],
};

const statusText = (): Record<string, string> => ({
  active: translate('active'),
  trial: translate('trial'),
  activated: translate('activated'),
  late: translate('latency'),
  expired: translate('expired'),
  disabled: translate('disabled'),
  unknown: translate('unknown'),
});

const eventText = (): Record<string, string> => ({
  license_created: translate('createLicense'),
  installation_activated: translate('activateInstallation'),
  installation_heartbeat: translate('installationHeartbeat'),
});

const featureText = (): Record<string, string> => ({
  collection: translate('collection'),
  ai_analysis: translate('aiAnalysis'),
  playbook_execution: translate('controlledAgentExecution'),
  weekly_report: translate('weeklyReport'),
});

function App() {
  const { t, locale } = useLanguage();
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [authChecking, setAuthChecking] = useState(true);
  const [authWorking, setAuthWorking] = useState(false);
  const [authError, setAuthError] = useState<SignInIssue | null>(null);
  const [payload, setPayload] = useState<CloudPayload>({ dashboard: emptyCloudOverview, licenses: [], installations: [] });
  const [activeSection, setActiveSection] = useState<CloudSection>('overview');
  const [loading, setLoading] = useState(true);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [filter, setFilter] = useState('');
  const [licenseModalOpen, setLicenseModalOpen] = useState(false);
  const [detail, setDetail] = useState<{ title: string; content: React.ReactNode } | null>(null);
  const [licenseForm] = Form.useForm();
  const [loginForm] = Form.useForm<LoginValues>();

  useEffect(() => {
    setNotice(null);
  }, [activeSection, locale, currentUser?.username]);

  async function refreshData() {
    setLoading(true);
    try {
      const [dashboard, licenses, installations] = await Promise.all([
        apiJson<CloudOverview>('/api/cloud/dashboard'),
        fetchItems<LicenseRow>('/api/cloud/licenses'),
        fetchItems<InstallationRow>('/api/cloud/installations'),
      ]);
      setPayload({ dashboard, licenses, installations });
      setError(null);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    apiJson<AuthUser>('/api/auth/me')
      .then((user) => {
        signedIn(user.username, true);
        setCurrentUser(user);
        return refreshData();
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
      await refreshData();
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
    setPayload({ dashboard: emptyCloudOverview, licenses: [], installations: [] });
  }

  const versionCount = useMemo(() => Object.keys(payload.dashboard.installation_summary.by_version ?? {}).length, [payload.dashboard.installation_summary.by_version]);
  const filteredPayload = useMemo(() => filterPayload(payload, filter), [payload, filter]);

  async function runAction(successMessage: string, action: () => Promise<unknown>, refresh = true) {
    setWorking(true);
    try {
      const result = await action();
      setNotice(successMessage);
      if (refresh) {
        await refreshData();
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

  const context: RenderContext = {
    section: activeSection,
    payload: filteredPayload,
    rawPayload: payload,
    loading,
    working,
    versionCount,
    filter,
    setFilter,
    setActiveSection,
    setLicenseModalOpen,
    setDetail,
    copyText,
    runAction,
  };

  if (authChecking) return <AuthLoading label={t('checking')} />;
  if (!currentUser) return <CloudLogin form={loginForm} loading={authWorking} error={authError} onIdentityChange={() => setAuthError(null)} onFinish={submitLogin} />;

  return (
    <ConfigProvider
      locale={locale}
      theme={{
        algorithm: antdTheme.darkAlgorithm,
        token: {
          borderRadius: 6,
          colorBgLayout: '#050a12',
          colorBgContainer: '#141e27',
          colorBgElevated: '#18242e',
          colorBorder: '#2b3945',
          colorBorderSecondary: '#22303b',
          colorPrimary: '#70e1c1',
          colorLink: '#60a5fa',
          colorSuccess: '#37d67a',
          colorWarning: '#ffd166',
          colorError: '#ff5d73',
          colorText: '#f1f5f9',
          colorTextSecondary: '#a9b5c1',
          controlHeight: 34,
          fontSize: 14,
          fontFamily: 'Inter, PingFang SC, Microsoft YaHei, system-ui, sans-serif',
        },
      }}
    >
      <Layout className="shell">
        <Layout.Sider width={216} className="sider">
          <div className="brand">
            <span className="brand-mark" aria-hidden="true" />
            <span className="brand-copy">
              <strong>{t('brand')}</strong>
              <small>{t('service')}</small>
            </span>
          </div>
          <Menu
            mode="inline"
            selectedKeys={[activeSection]}
            onClick={({ key }) => setActiveSection(key as CloudSection)}
            items={[
              { key: 'overview', icon: <BarChart3 size={17} />, label: t('nav_overview') },
              { key: 'customers', icon: <Building2 size={17} />, label: t('nav_customers') },
              { key: 'licenses', icon: <FileKey2 size={17} />, label: t('nav_licenses') },
              { key: 'installations', icon: <RadioTower size={17} />, label: t('nav_installations') },
              { key: 'models', icon: <Bot size={17} />, label: t('nav_models') },
              { key: 'gateway', icon: <SlidersHorizontal size={17} />, label: t('nav_gateway') },
              { key: 'packages', icon: <PackageCheck size={17} />, label: t('nav_packages') },
              { key: 'audit', icon: <ScrollText size={17} />, label: t('nav_audit') },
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
                <Badge status={error ? 'warning' : 'success'} text={error ? t('offline') : t('online')} />
                <Tag color="blue">{t('versions')} · {versionCount}</Tag>
              </Space>
              <Space>
                <LanguageSwitch user={currentUser.username} />
                <Tag icon={<ShieldCheck size={13} />} color="cyan">{t(currentUser.role)}</Tag>
                <Button icon={<RefreshCcw size={16} />} loading={loading} onClick={refreshData}>{t('refresh')}</Button>
                <Button icon={<Boxes size={16} />} onClick={() => setDetail({ title: translate('releaseChannels'), content: <InstallCommand copyText={copyText} /> })}>{t('release')}</Button>
                <Button icon={<LogOut size={16} />} onClick={signOut}>{t('signOut')}</Button>
              </Space>
            </div>
          </Layout.Header>
          <Layout.Content className="content">
            {error ? <Alert className="top-alert" type="warning" showIcon closable message={translate('notice')} description={error} onClose={() => setError(null)} /> : null}
            {notice ? <Alert className="top-alert" type="success" showIcon closable message={notice} onClose={() => setNotice(null)} /> : null}
            {renderCloudSection(context)}
          </Layout.Content>
        </Layout>
      </Layout>

      <Drawer title={detail?.title} width={640} open={Boolean(detail)} onClose={() => setDetail(null)}>
        {detail?.content}
      </Drawer>

      <Modal title={translate('createLicense')} open={licenseModalOpen} confirmLoading={working} onCancel={() => setLicenseModalOpen(false)} onOk={() => licenseForm.submit()} okText={translate('createLabel')} cancelText={translate('cancel')}>
        <Form
          form={licenseForm}
          layout="vertical"
          initialValues={{
            max_assets: 100,
            expires_in_days: 365,
            enabled_features: ['collection', 'ai_analysis', 'playbook_execution', 'weekly_report'],
            allowed_modes: ['playbook'],
          }}
          onFinish={(values) => runAction(translate('licenseCreated'), async () => {
            const created = await apiJson('/api/cloud/licenses', postBody(values));
            setDetail({ title: translate('newLicense'), content: <JsonView data={created} /> });
            return created;
          }).then((result) => {
            if (!result) return;
            licenseForm.resetFields();
            setLicenseModalOpen(false);
          })}
        >
          <Form.Item name="customer_id" label={translate('customerId')} rules={[{ required: true, message: translate('enterACustomerId') }]}><Input placeholder="customer_demo" /></Form.Item>
          <Form.Item name="partner_id" label={translate('partnerId')} rules={[{ required: true, message: translate('enterAPartnerId') }]}><Input placeholder="partner_demo" /></Form.Item>
          <Form.Item name="max_assets" label={translate('assetQuota')} rules={[{ required: true }]}><InputNumber min={1} max={500} className="full-width" /></Form.Item>
          <Form.Item name="expires_in_days" label={translate('validityInDays')} rules={[{ required: true }]}><InputNumber min={1} className="full-width" /></Form.Item>
          <Form.Item name="enabled_features" label={translate('enabledFeatures')}><Checkbox.Group options={featureOptions()} /></Form.Item>
          <Form.Item name="allowed_modes" label={translate('allowedModes')}><Checkbox.Group options={[{ value: 'playbook', label: translate('controlledExecutionMode') }]} /></Form.Item>
        </Form>
      </Modal>
    </ConfigProvider>
  );
}

type RenderContext = {
  section: CloudSection;
  payload: CloudPayload;
  rawPayload: CloudPayload;
  loading: boolean;
  working: boolean;
  versionCount: number;
  filter: string;
  setFilter: (value: string) => void;
  setActiveSection: (section: CloudSection) => void;
  setLicenseModalOpen: (open: boolean) => void;
  setDetail: (detail: { title: string; content: React.ReactNode }) => void;
  copyText: (text: string, labelText?: string) => Promise<void>;
  runAction: (successMessage: string, action: () => Promise<unknown>, refresh?: boolean) => Promise<unknown>;
};

type CloudMetricTone = 'neutral' | 'primary' | 'success' | 'warning' | 'danger';

type CloudMetricCardProps = {
  title: string;
  value: React.ReactNode;
  suffix?: React.ReactNode;
  hint: React.ReactNode;
  tone?: CloudMetricTone;
  loading?: boolean;
  onClick?: () => void;
};

function renderCloudHero(ctx: RenderContext) {
  const { dashboard } = ctx.payload;
  const licenseTotal = dashboard.license_count;
  const installationTotal = dashboard.installation_count;
  const lateHeartbeats = dashboard.heartbeat_summary.late;
  const usage = dashboard.asset_usage_summary.usage_percent;
  const auditCount = dashboard.recent_audit_items.length;
  return (
    <section className="cloud-hero">
      <div className="cloud-hero-main">
        <Typography.Text className="hero-kicker">{translate('wardfinchCloud')}</Typography.Text>
        <Typography.Title level={2}>{translate('licenseOperations')}</Typography.Title>
        <Typography.Paragraph>
          {translate('manageCustomerLicensesInstallationsHeartbeatsAssetQuotas')}
        </Typography.Paragraph>
        <Space wrap>
          <Button type="primary" onClick={() => ctx.setLicenseModalOpen(true)}>{translate('createLicense')}</Button>
          <Button onClick={() => ctx.setActiveSection('installations')}>{translate('viewInstallations')}</Button>
          <Button onClick={() => ctx.setActiveSection('packages')}>{translate('packages')}</Button>
        </Space>
      </div>
      <div className="cloud-hero-side">
        <div className="hero-status-row">
          <span>{translate('customers')}</span>
          <strong>{licenseTotal}</strong>
          <small>{translate('licenses')} {installationTotal} {translate('installations')}</small>
        </div>
        <div className={lateHeartbeats > 0 ? 'hero-status-row is-attention' : 'hero-status-row is-calm'}>
          <span>{translate('installationHealth')}</span>
          <strong>{lateHeartbeats}</strong>
          <small>{translate('lateHeartbeats')}</small>
        </div>
        <div className={usage >= 80 ? 'hero-status-row is-attention' : 'hero-status-row'}>
          <span>{translate('quotaRisk')}</span>
          <Progress percent={usage} size="small" showInfo={false} />
          <small>{dashboard.asset_usage_summary.used_assets} / {dashboard.asset_usage_summary.max_assets} {translate('assetUsageUnit')}</small>
        </div>
        <div className="hero-status-row is-calm">
          <span>{translate('releaseSecurity')}</span>
          <strong>{translate('signature')}</strong>
          <small>{auditCount} {translate('recentCloudAuditEntries')}</small>
        </div>
      </div>
    </section>
  );
}

function CloudMetricCard({ title, value, suffix, hint, tone = 'neutral', loading, onClick }: CloudMetricCardProps) {
  const content = (
    <>
      <span className="metric-label">{title}</span>
      <strong className="metric-value">
        {loading ? translate('loading') : value}
        {suffix ? <small>{suffix}</small> : null}
      </strong>
      <span className="metric-hint">{hint}</span>
    </>
  );
  const className = `metric-card tone-${tone}${onClick ? ' is-clickable' : ''}`;
  if (onClick) {
    return <button type="button" className={`${className} as-button`} onClick={onClick} disabled={loading}>{content}</button>;
  }
  return <div className={className} aria-busy={loading}>{content}</div>;
}

function renderCloudSection(ctx: RenderContext) {
  switch (ctx.section) {
    case 'customers':
      return renderCustomers(ctx);
    case 'licenses':
      return renderLicenses(ctx);
    case 'installations':
      return renderInstallations(ctx);
    case 'models':
      return <ModelManagement />;
    case 'gateway':
      return <ModelGateway />;
    case 'packages':
      return renderPackages(ctx);
    case 'audit':
      return renderAudit(ctx);
    case 'overview':
    default:
      return renderOverview(ctx);
  }
}

function renderOverview(ctx: RenderContext) {
  const { payload, loading, versionCount } = ctx;
  return (
    <>
      {renderCloudHero(ctx)}
      <div className="summary-grid cloud-summary">
        <CloudMetricCard
          title={translate('license')}
          value={payload.dashboard.license_count}
          hint={translate('statusLabel', { v0: formatCountMap(payload.dashboard.license_summary.by_status) })}
          tone="primary"
          loading={loading}
          onClick={() => ctx.setActiveSection('licenses')}
        />
        <CloudMetricCard
          title={translate('installation')}
          value={payload.dashboard.installation_count}
          hint={translate('activeLabel', { v0: payload.dashboard.active_installation_count })}
          tone="success"
          loading={loading}
          onClick={() => ctx.setActiveSection('installations')}
        />
        <CloudMetricCard
          title={translate('activeHeartbeats')}
          value={payload.dashboard.active_installation_count}
          hint={translate('late', { v0: payload.dashboard.heartbeat_summary.late })}
          tone={payload.dashboard.heartbeat_summary.late > 0 ? 'warning' : 'success'}
          loading={loading}
          onClick={() => ctx.setActiveSection('installations')}
        />
        <CloudMetricCard
          title={translate('assetQuota')}
          value={payload.dashboard.asset_usage_summary.used_assets}
          suffix={`/ ${payload.dashboard.asset_usage_summary.max_assets}`}
          hint={translate('usage', { v0: payload.dashboard.asset_usage_summary.usage_percent })}
          tone={payload.dashboard.asset_usage_summary.usage_percent >= 80 ? 'warning' : 'neutral'}
          loading={loading}
          onClick={() => ctx.setActiveSection('licenses')}
        />
        <CloudMetricCard
          title={translate('heartbeatHistory')}
          value={payload.dashboard.heartbeat_count}
          hint={translate('installationReporting')}
          tone="neutral"
          loading={loading}
          onClick={() => ctx.setActiveSection('audit')}
        />
        <CloudMetricCard
          title={translate('centerVersion')}
          value={versionCount}
          hint={translate('distribution', { v0: formatCountMap(payload.dashboard.installation_summary.by_version) })}
          tone="primary"
          loading={loading}
          onClick={() => ctx.setActiveSection('packages')}
        />
      </div>
      <section className="workbench">
        <Card title={translate('assetQuotaUsage')} size="small" loading={loading} extra={<Button size="small" onClick={() => ctx.setActiveSection('licenses')}>{translate('viewLicenses')}</Button>}>
          <Space direction="vertical" className="full-width" size={14}>
            <Progress percent={payload.dashboard.asset_usage_summary.usage_percent} size="small" />
            <div className="metric-strip">
              <span>{translate('assetsUsedLabel')}{payload.dashboard.asset_usage_summary.used_assets}</span>
              <span>{translate('totalQuota')}{payload.dashboard.asset_usage_summary.max_assets}</span>
              <span>{translate('licenseStatusLabel')}{formatCountMap(payload.dashboard.license_summary.by_status)}</span>
            </div>
          </Space>
        </Card>
        <Card title={translate('installationHealth')} size="small" loading={loading} extra={<Button size="small" onClick={() => ctx.setActiveSection('installations')}>{translate('viewInstallations')}</Button>}>
          <div className="health-grid">
            <div><span>{translate('activeState')}</span><strong>{payload.dashboard.heartbeat_summary.active}</strong></div>
            <div><span>{translate('latency')}</span><strong>{payload.dashboard.heartbeat_summary.late}</strong></div>
            <div><span>{translate('version')}</span><strong>{formatCountMap(payload.dashboard.installation_summary.by_version)}</strong></div>
          </div>
        </Card>
      </section>
      <section className="overview-table-stack">
        {renderLicenseTable(ctx)}
        {renderInstallationTable(ctx)}
      </section>
      <section className="single-panel">{renderAuditTable(ctx)}</section>
    </>
  );
}

function renderCustomers(ctx: RenderContext) {
  const rows = buildCustomerRows(ctx.payload);
  return (
    <>
      <PageActions>
        <Input.Search placeholder={translate('filterByCustomerOrPartner')} allowClear value={ctx.filter} onChange={(event) => ctx.setFilter(event.target.value)} className="toolbar-search" />
      </PageActions>
      <div className="summary-grid">
        <Card size="small" loading={ctx.loading}><Statistic title={translate('customerPartner')} value={rows.length} /></Card>
        <Card size="small" loading={ctx.loading}><Statistic title={translate('license')} value={ctx.payload.licenses.length} /></Card>
        <Card size="small" loading={ctx.loading}><Statistic title={translate('installation')} value={ctx.payload.installations.length} /></Card>
        <Card size="small" loading={ctx.loading}><Statistic title={translate('assetQuota')} value={sum(rows.map((row) => row.max_assets))} /></Card>
      </div>
      <section className="single-panel">
        <Card title={translate('customersAndPartners')} size="small" loading={ctx.loading}>
          <Table
            rowKey={(row) => `${row.customer_id}-${row.partner_id}`}
            size="small"
            pagination={false}
            dataSource={rows}
            columns={[
              { title: translate('customerId'), dataIndex: 'customer_id' },
              { title: translate('partnerId'), dataIndex: 'partner_id' },
              { title: translate('license'), dataIndex: 'license_count' },
              { title: translate('assetQuota'), dataIndex: 'max_assets' },
              { title: translate('status'), dataIndex: 'status', render: (value: string) => <Tag color={statusColor(value)}>{label(statusText(), value)}</Tag> },
              { title: translate('actions'), render: (_, row: CustomerRow) => <Button size="small" onClick={() => ctx.setDetail({ title: translate('customerDetails', { v0: row.customer_id }), content: <JsonView data={row} /> })}>{translate('viewDetails')}</Button> },
            ]}
          />
        </Card>
      </section>
    </>
  );
}

function renderLicenses(ctx: RenderContext) {
  return (
    <>
      <PageActions>
        <Input.Search placeholder={translate('filterByLicenseCustomerOrPartner')} allowClear value={ctx.filter} onChange={(event) => ctx.setFilter(event.target.value)} className="toolbar-search" />
        <Button type="primary" icon={<Plus size={16} />} onClick={() => ctx.setLicenseModalOpen(true)}>{translate('createLicense')}</Button>
      </PageActions>
      <div className="summary-grid">
        <Card size="small" loading={ctx.loading}><Statistic title={translate('license')} value={ctx.payload.licenses.length} /></Card>
        <Card size="small" loading={ctx.loading}><Statistic title={translate('activeLicenses')} value={countWhere(ctx.payload.licenses, (row) => row.status === 'active')} /></Card>
        <Card size="small" loading={ctx.loading}><Statistic title={translate('assetQuota')} value={sum(ctx.payload.licenses.map((row) => row.max_assets))} /></Card>
        <Card size="small" loading={ctx.loading}><Statistic title={translate('installation')} value={ctx.payload.installations.length} /></Card>
      </div>
      <section className="single-panel">{renderLicenseTable(ctx)}</section>
    </>
  );
}

function renderInstallations(ctx: RenderContext) {
  return (
    <>
      <PageActions>
        <Input.Search placeholder={translate('filterByInstallationCustomerOrPartner')} allowClear value={ctx.filter} onChange={(event) => ctx.setFilter(event.target.value)} className="toolbar-search" />
      </PageActions>
      <div className="summary-grid">
        <Card size="small" loading={ctx.loading}><Statistic title={translate('installation')} value={ctx.payload.installations.length} /></Card>
        <Card size="small" loading={ctx.loading}><Statistic title={translate('activeHeartbeats')} value={ctx.payload.dashboard.active_installation_count} /></Card>
        <Card size="small" loading={ctx.loading}><Statistic title={translate('lateHeartbeatsLabel')} value={ctx.payload.dashboard.heartbeat_summary.late} /></Card>
        <Card size="small" loading={ctx.loading}><Statistic title={translate('centerVersion')} value={ctx.versionCount} /></Card>
      </div>
      <section className="single-panel">{renderInstallationTable(ctx)}</section>
    </>
  );
}

function renderPackages(ctx: RenderContext) {
  return (
    <section className="workbench release-workbench">
      <Card title={translate('releaseStatus')} size="small" loading={ctx.loading}>
        <InstallCommand copyText={ctx.copyText} />
      </Card>
      <Card title={translate('versions')} size="small" loading={ctx.loading}>
        <Table rowKey="name" size="small" pagination={false} dataSource={countRows(ctx.payload.dashboard.installation_summary.by_version)} columns={countColumns(translate('version'))} />
      </Card>
    </section>
  );
}

function renderAudit(ctx: RenderContext) {
  return (
    <>
      <PageActions>
        <Input.Search placeholder={translate('filterAuditEvents')} allowClear value={ctx.filter} onChange={(event) => ctx.setFilter(event.target.value)} className="toolbar-search" />
        <Button onClick={() => ctx.copyText(JSON.stringify(ctx.payload.dashboard.recent_audit_items, null, 2), translate('auditHistory'))}>{translate('exportCopy')}</Button>
      </PageActions>
      <div className="summary-grid">
        <Card size="small" loading={ctx.loading}><Statistic title={translate('auditHistory')} value={ctx.payload.dashboard.recent_audit_items.length} /></Card>
        <Card size="small" loading={ctx.loading}><Statistic title={translate('license')} value={ctx.payload.licenses.length} /></Card>
        <Card size="small" loading={ctx.loading}><Statistic title={translate('installation')} value={ctx.payload.installations.length} /></Card>
        <Card size="small" loading={ctx.loading}><Statistic title={translate('heartbeatHistory')} value={ctx.payload.dashboard.heartbeat_count} /></Card>
      </div>
      <section className="single-panel">{renderAuditTable(ctx)}</section>
    </>
  );
}

function renderLicenseTable(ctx: RenderContext) {
  return (
    <Card title={translate('licenseManagement')} size="small" loading={ctx.loading}>
      <Table
        rowKey="license_id"
        size="small"
        pagination={false}
        dataSource={ctx.payload.licenses}
        columns={[
          { title: translate('customerId'), dataIndex: 'customer_id' },
          { title: translate('partnerId'), dataIndex: 'partner_id' },
          { title: translate('status'), dataIndex: 'status', render: (value: string) => <Tag color={statusColor(value)}>{label(statusText(), value)}</Tag> },
          { title: translate('assetQuota'), dataIndex: 'max_assets' },
          { title: translate('expires'), dataIndex: 'expires_at', render: formatTime },
          {
            title: translate('actions'),
            render: (_, row: LicenseRow) => (
              <Space size={6}>
                <Tooltip title={translate('viewLicenseDetails')}><Button aria-label={translate('viewLicenseDetails')} size="small" type="text" icon={<FileKey2 size={16} />} onClick={() => ctx.setDetail({ title: translate('licenseDetailsLabel', { v0: row.license_id }), content: <JsonView data={row} /> })} /></Tooltip>
                <Tooltip title={translate('configureModelAccess')}><Button aria-label={translate('configureModelAccess')} size="small" type="text" icon={<SlidersHorizontal size={16} />} onClick={() => ctx.setDetail({ title: translate('modelAccess', { v0: row.license_id }), content: <LicenseModelAccess licenseId={row.license_id} /> })} /></Tooltip>
                <Button size="small" onClick={() => ctx.copyText(row.license_id, translate('licenseId'))}>{translate('copy')}</Button>
              </Space>
            ),
          },
        ]}
      />
    </Card>
  );
}

function renderInstallationTable(ctx: RenderContext) {
  return (
    <Card title={translate('installation')} size="small" loading={ctx.loading}>
      <Table
        rowKey="installation_id"
        size="small"
        pagination={false}
        dataSource={ctx.payload.installations}
        columns={[
          { title: translate('installation'), dataIndex: 'installation_id' },
          { title: translate('customerId'), dataIndex: 'customer_id' },
          { title: translate('partnerId'), dataIndex: 'partner_id' },
          { title: translate('centerVersion'), dataIndex: 'center_version' },
          { title: translate('assetCount'), dataIndex: 'asset_count' },
          { title: translate('heartbeat'), dataIndex: 'heartbeat_status', render: (value: string) => <Tag color={statusColor(value)}>{label(statusText(), value)}</Tag> },
          {
            title: translate('actions'),
            render: (_, row: InstallationRow) => (
              <Space size={6}>
                <Button size="small" onClick={() => ctx.setDetail({ title: translate('installationDetails', { v0: row.installation_id }), content: <JsonView data={row} /> })}>{translate('viewDetails')}</Button>
                <Button size="small" onClick={() => ctx.copyText(row.installation_id, translate('installationId'))}>{translate('copy')}</Button>
              </Space>
            ),
          },
        ]}
      />
    </Card>
  );
}

function renderAuditTable(ctx: RenderContext) {
  return (
    <Card title={translate('recentCloudActivity')} size="small" loading={ctx.loading}>
      <Table
        rowKey="audit_id"
        size="small"
        pagination={false}
        dataSource={ctx.payload.dashboard.recent_audit_items}
        columns={[
          { title: translate('incident'), dataIndex: 'event_type', render: (value: string) => label(eventText(), value) },
          { title: translate('time'), dataIndex: 'created_at', render: formatTime },
          { title: translate('detailsAction'), dataIndex: 'payload', render: (value: Record<string, unknown>) => formatPayload(value) },
          { title: translate('actions'), render: (_, row: CloudOverview['recent_audit_items'][number]) => <Button size="small" onClick={() => ctx.setDetail({ title: translate('auditDetails', { v0: row.audit_id }), content: <JsonView data={row} /> })}>{translate('viewDetails')}</Button> },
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

// Only public HTTPS origins can appear in the generated shell command.
function httpsOrigin(value: string) {
  const match = /^https:\/\/([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?\/?$/.exec(value);
  if (!match || match[1].length > 253) return '';
  if (match[1].split('.').some(label => !label || label.length > 63 || label.startsWith('-') || label.endsWith('-'))) return '';
  if (match[2] && (+match[2] < 1 || +match[2] > 65535)) return '';
  return `https://${match[1]}${match[2] ? ':' + match[2] : ''}`;
}

function InstallCommand({ copyText }: { copyText: (text: string, labelText?: string) => Promise<void> }) {
  const { language } = useLanguage();
  const id = React.useId();
  const [cloud, setCloud] = useState(() => httpsOrigin(window.location.origin));
  const [center, setCenter] = useState('');
  const cloudUrl = httpsOrigin(cloud);
  const publicUrl = httpsOrigin(center);
  const [checksum, setChecksum] = useState('');
  const validChecksum = !checksum || /^[a-f0-9]{64}$/i.test(checksum);
  const valid = Boolean(cloudUrl && (!center || publicUrl) && validChecksum);
  const lang = language === 'en-US' ? 'en-US' : 'zh-CN';
  const args = valid ? `'${cloudUrl}'${publicUrl ? ` --public-url '${publicUrl}'` : ''} --lang ${lang}` : '';
  const command = valid ? [
    checksum ? translate('installWithChecksum') : translate('installComment'),
    '(',
    '  set -eu',
    '  set -- ./smartops-center-linux-amd64-*.run',
    `  [ "$#" -eq 1 ] && [ -f "$1" ] || { echo '${translate('oneCenterPackage')}' >&2; exit 1; }`,
    '  bundle="$1"',
    ...(checksum ? [
      '  actual="$(sha256sum < "$bundle")"',
      `  [ "\${actual%% *}" = '${checksum.toLowerCase()}' ] || { echo '${translate('checksumMismatch')}' >&2; exit 1; }`,
    ] : []),
    '  chmod +x "$bundle"',
    '  "$bundle" verify --require-signed',
    `  "$bundle" check --cloud-url ${args}`,
    `  sudo "$bundle" install --cloud-url ${args}`,
    `  sudo "$bundle" health --lang ${lang}`,
    ')',
  ].join('\n') : '';
  return <section className="install-command">
    <p>{translate('defaultInstallationCommandForIntegrators')}</p>
    <label htmlFor={id}>{translate('cloudOrigin')}</label>
    <Input id={id} value={cloud} autoComplete="off" placeholder="https://cloud.example.org"
      onChange={event => setCloud(event.target.value.trim())} status={cloud && !cloudUrl ? 'error' : undefined} />
    <label htmlFor={id + '-center'}>{translate('publicOrigin')}</label>
    <Input id={id + '-center'} value={center} autoComplete="off" placeholder="https://center.example.org"
      onChange={event => setCenter(event.target.value.trim())} status={center && !publicUrl ? 'error' : undefined} />
    <label htmlFor={id + '-checksum'}>{translate('publisherChecksum')}</label>
    <Input id={id + '-checksum'} value={checksum} autoComplete="off" spellCheck={false}
      placeholder={translate('publisherChecksumHint')} status={validChecksum ? undefined : 'error'}
      aria-invalid={!validChecksum} onChange={event => setChecksum(event.target.value.trim())} />
    {valid ? <pre className="code-block">{command}</pre> :
      <Alert type="info" showIcon message={validChecksum ? translate('addressFormat') : translate('invalidChecksum')} />}
    <Button type="primary" disabled={!valid} icon={<ClipboardCopy size={16} />}
      onClick={() => copyText(command, translate('installationCommand'))}>{translate('copyInstallationCommand')}</Button>
  </section>;
}

async function fetchItems<T>(url: string): Promise<T[]> {
  const payload = await apiJson<{ items: T[] }>(url);
  return payload.items;
}

function postBody(body: unknown): RequestInit {
  return { method: "POST", headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
}

function filterPayload(payload: CloudPayload, filter: string): CloudPayload {
  const keyword = filter.trim().toLowerCase();
  if (!keyword) return payload;
  const contains = (value: unknown) => String(value ?? '').toLowerCase().includes(keyword);
  return {
    dashboard: {
      ...payload.dashboard,
      recent_audit_items: payload.dashboard.recent_audit_items.filter((item) => contains(item.event_type) || contains(JSON.stringify(item.payload))),
    },
    licenses: payload.licenses.filter((item) => contains(item.license_id) || contains(item.customer_id) || contains(item.partner_id) || contains(item.status)),
    installations: payload.installations.filter((item) => contains(item.installation_id) || contains(item.customer_id) || contains(item.partner_id) || contains(item.center_version)),
  };
}

function buildCustomerRows(payload: CloudPayload): CustomerRow[] {
  const rows = new Map<string, CustomerRow>();
  for (const license of payload.licenses) {
    const key = `${license.customer_id}-${license.partner_id}`;
    const current = rows.get(key);
    if (current) {
      current.license_count += 1;
      current.max_assets += license.max_assets;
      if (license.status === 'active') current.status = 'active';
    } else {
      rows.set(key, { customer_id: license.customer_id, partner_id: license.partner_id, license_count: 1, max_assets: license.max_assets, status: license.status });
    }
  }
  return Array.from(rows.values());
}

function featureOptions() {
  return Object.entries(featureText()).map(([value, labelText]) => ({ value, label: labelText }));
}

function countRows(value?: CountMap) {
  return Object.entries(value ?? {}).map(([name, count]) => ({ name, count }));
}

function countColumns(title: string) {
  return [
    { title, dataIndex: 'name' },
    { title: translate('quantity'), dataIndex: 'count' },
  ];
}

function countWhere<T>(items: T[], predicate: (item: T) => boolean) {
  return items.filter(predicate).length;
}

function sum(values: number[]) {
  return values.reduce((total, value) => total + value, 0);
}

function formatCountMap(value?: CountMap) {
  if (!value || Object.keys(value).length === 0) return translate('unavailable');
  return Object.entries(value).map(([key, count]) => `${label(statusText(), key)} ${count}`).join('，');
}

function label(map: Record<string, string>, value?: string | null) {
  if (!value) return translate('unknown');
  return map[value] ?? value;
}

function statusColor(value?: string) {
  if (value === 'active') return 'green';
  if (value === 'trial' || value === 'activated' || value === 'late') return 'gold';
  if (value === 'expired' || value === 'disabled') return 'red';
  return 'default';
}

function formatTime(value?: string | null) {
  return formatChinaTime(value);
}

function formatPayload(value: Record<string, unknown>) {
  const entries = Object.entries(value);
  if (entries.length === 0) return translate('none');
  return entries.map(([key, item]) => `${key}: ${String(item)}`).join('，');
}

function errorMessage(err: unknown) {
  return err instanceof Error ? err.message : translate('operationFailed');
}

function AuthLoading({ label: labelText }: { label: string }) {
  return <div className="auth-shell"><div className="auth-loading"><span className="brand-mark" aria-hidden="true" /><Typography.Text>{labelText}</Typography.Text></div></div>;
}

function CloudLogin({ form, loading, error, onIdentityChange, onFinish }: {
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

ReactDOM.createRoot(document.getElementById('root')!).render(<App />);
