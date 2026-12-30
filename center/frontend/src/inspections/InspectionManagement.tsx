import { inspectionTierLabel, translate, useLanguage } from '../i18n';
import { useState } from 'react';
import { Button, Card, Descriptions, Drawer, Space, Statistic, Switch, Table, Tag, Tooltip, Typography } from 'antd';
import { Play, Plus } from 'lucide-react';
import { formatChinaTime } from '../time';

type ApiRequest = <T>(url: string, options?: RequestInit) => Promise<T>;

export type CollectionJobRow = {
  job_id: string;
  name: string;
  asset_ids: string[];
  template_id: string;
  schedule: string;
  timezone: string;
  next_run_at?: string | null;
  last_run_at?: string | null;
  enabled: boolean;
  created_at?: string | null;
};

export type CollectionRunRow = {
  run_id: string;
  job_id: string;
  status: string;
  trigger_source: 'manual' | 'schedule';
  total_assets: number;
  success_assets: number;
  failed_assets: number;
  started_at?: string | null;
  ended_at?: string | null;
};

export type CollectionTemplate = {
  id: string;
  target_asset_types: string[];
  commands: Array<{ id: string; command: string; source_type: string; timeout: number }>;
};

export function inspectionTemplateLabel(id: string) {
  switch (id) {
    case 'linux_basic_collect': return translate('linuxInspection');
    case 'nginx_basic_collect': return translate('nginxInspection');
    case 'caddy_basic_collect': return translate('caddyInspection');
    case 'linux_file_integrity': return translate('fileInspection');
    case 'linux_tcp_listeners': return translate('listenerInspection');
    default: return id.startsWith('linux_fleet_') ? inspectionTierLabel(id) : id;
  }
}

type Props = {
  jobs: CollectionJobRow[];
  runs: CollectionRunRow[];
  templates: CollectionTemplate[];
  healthPercent: number | null;
  role: 'system_admin' | 'operations_user';
  loading: boolean;
  working: boolean;
  onCreate: () => void;
  onProfiles: () => void;
  request: ApiRequest;
  runAction: (successMessage: string, action: () => Promise<unknown>, refresh?: boolean) => Promise<unknown>;
};

const schedulePresets = (): Record<string, string> => ({
  '*/5 * * * *': translate('every5Minutes'),
  '0 * * * *': translate('hourly'),
  '0 2 * * *': translate('dailyAt0200'),
  '0 9 * * 1-5': translate('weekdaysAt0900'),
});
const assetTypeText = (): Record<string, string> => ({ host_linux: translate('linuxHost'), nginx: 'Nginx', caddy: 'Caddy' });
const statusText = (): Record<string, string> => ({
  queued: translate('queued'), running: translate('running'), success: translate('successful'), failed: translate('failed'), partial_failure: translate('partiallyFailed'), cancelled: translate('cancelled'),
});

function postBody(body: unknown): RequestInit {
  return { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
}

function statusColor(value: string) {
  if (value === 'success') return 'green';
  if (value === 'failed') return 'red';
  if (value === 'partial_failure') return 'gold';
  return 'blue';
}

function formatTime(value?: string | null) {
  return formatChinaTime(value);
}

function scheduleLabel(value: string) {
  if (value === 'manual') return translate('runManually');
  return schedulePresets()[value] ?? value;
}

function runMessage(run: CollectionRunRow) {
  if (run.status === 'queued') return translate('theTaskIsQueued');
  if (run.status === 'running') return translate('theTaskIsRunningCheckBackShortly');
  if (run.status === 'success') return translate('inspectionsSucceededForAllAssets');
  if (run.status === 'partial_failure') return translate('someInspectionsAreIncompleteCheckAssetConnectivity');
  if (run.status === 'failed') return translate('inspectionIncompleteVerifyConnectivityCredentialsAndTask');
  if (run.status === 'cancelled') return translate('taskCancelledExecutionStopped');
  return translate('statusUpdatedRefreshToSeeTheCurrent');
}

function JsonDetail({ value }: { value: unknown }) {
  return <pre className="code-block">{JSON.stringify(value, null, 2)}</pre>;
}

export function InspectionManagement({ jobs, runs, templates, healthPercent, role, loading, working, onCreate, onProfiles, request, runAction }: Props) {
  const { t } = useLanguage();
  const canManage = role === 'system_admin' || role === 'operations_user';
  const [detail, setDetail] = useState<{ title: string; content: React.ReactNode } | null>(null);

  async function openRunDetail(run: CollectionRunRow) {
    await runAction(translate('runDetailsLoaded'), async () => {
      const current = await request<CollectionRunRow>(`/api/collection/runs/${run.run_id}`);
      setDetail({ title: `${current.status === 'failed' || current.status === 'partial_failure' ? translate('failureDetails') : translate('runDetails')}：${current.run_id}`, content: <RunDetail run={current} /> });
      return current;
    }, false);
  }

  return <>
    <div className="page-actions"><Button onClick={onProfiles}>{t('nav_fleet')}</Button>
    {canManage ? <Button type="primary" icon={<Plus size={16} />} onClick={onCreate}>{translate('newInspection')}</Button> : null}</div>
    <div className="summary-grid">
      <Card size="small" loading={loading}><Statistic title={translate('inspectionsLabel')} value={jobs.length} /></Card>
      <Card size="small" loading={loading}><Statistic title={translate('inspectionRuns')} value={runs.length} /></Card>
      <Card size="small" loading={loading}><Statistic title={translate('queuedOrRunning')} value={runs.filter((run) => run.status === 'queued' || run.status === 'running').length} /></Card>
      <Card size="small" loading={loading}><Statistic title={translate('failedInspections')} value={runs.filter((run) => run.status === 'failed' || run.status === 'partial_failure').length} /></Card>
      <Card size="small" loading={loading}><Statistic title={translate('inspectionHealth')}
        value={healthPercent ?? translate('unknown')} suffix={healthPercent === null ? undefined : '%'} /></Card>
    </div>
    <section className="workbench">
      <Card title={translate('inspectionsLabel')} size="small" loading={loading}>
        <Table rowKey="job_id" size="small" pagination={false} dataSource={jobs} columns={[
          { title: translate('task'), dataIndex: 'name', render: (name: string, row: CollectionJobRow) =>
            row.template_id.startsWith('linux_fleet_') ? <Tooltip title={row.job_id}>WardFinch · {inspectionTierLabel(row.template_id)}</Tooltip> : name },
          { title: translate('template'), dataIndex: 'template_id', render: inspectionTemplateLabel },
          { title: translate('assetCount'), dataIndex: 'asset_ids', render: (value: string[]) => value.length },
          { title: translate('schedule'), dataIndex: 'schedule', render: scheduleLabel },
          { title: translate('timeZone'), dataIndex: 'timezone', render: (value: string) => value || '-' },
          { title: translate('nextRun'), dataIndex: 'next_run_at', render: formatTime },
          { title: translate('lastRun'), dataIndex: 'last_run_at', render: formatTime },
          { title: translate('scheduleStatus'), dataIndex: 'enabled', render: (enabled: boolean, row: CollectionJobRow) => row.template_id.startsWith('linux_fleet_') ?
            <Button size="small" onClick={onProfiles}>{t('nav_fleet')}</Button> : <Tooltip title={enabled ? translate('disableSchedule') : translate('enableSchedule')}><Switch size="small" checked={enabled} disabled={!canManage} loading={working} aria-label={enabled ? translate('disableSchedule') : translate('enableSchedule')} onChange={() => {
            const endpoint = enabled ? `/api/collection/jobs/${row.job_id}/disable` : `/api/collection/jobs/${row.job_id}/enable`;
            return runAction(enabled ? translate('inspectionScheduleDisabled') : translate('inspectionScheduleEnabled'), () => request(endpoint, postBody({})));
          }} /></Tooltip> },
          { title: translate('actions'), render: (_, row: CollectionJobRow) => <Space size={6}>
            {canManage && (row.enabled || !row.template_id.startsWith('linux_fleet_')) ? <Button size="small" icon={<Play size={14} />} loading={working} onClick={() => runAction(translate('inspectionStarted'), async () => {
              const result = await request(`/api/collection/jobs/${row.job_id}/run`, postBody({}));
              setDetail({ title: translate('runQueued', { v0: row.name }), content: <JsonDetail value={result} /> });
              return result;
            })}>{translate('runNow')}</Button> : null}
            <Button size="small" onClick={() => setDetail({ title: translate('inspection', { v0: row.name }), content: <JsonDetail value={row} /> })}>{translate('viewDetails')}</Button>
          </Space> },
        ]} />
      </Card>
      <Card title={translate('inspectionTemplates')} size="small" loading={loading}>
        <Table rowKey="id" size="small" pagination={false} dataSource={templates} columns={[
          { title: translate('templateId'), dataIndex: 'id', render: (id: string) => <Tooltip title={id}>{inspectionTemplateLabel(id)}</Tooltip> },
          { title: translate('supportedAssets'), dataIndex: 'target_asset_types', render: (value: string[]) => value.map((item) => assetTypeText()[item] ?? item).join('，') },
          { title: translate('commands'), dataIndex: 'commands', render: (value: unknown[]) => value.length },
          { title: translate('actions'), render: (_, row: CollectionTemplate) => <Button size="small" onClick={() => setDetail({ title: translate('templateDetails', { v0: row.id }), content: <JsonDetail value={row} /> })}>{translate('viewDetails')}</Button> },
        ]} />
      </Card>
    </section>
    <section className="single-panel">
      <Card title={translate('runHistory')} size="small" loading={loading}>
        <Table rowKey="run_id" size="small" pagination={{ pageSize: 10, hideOnSinglePage: true }} dataSource={runs} columns={[
          { title: translate('runId'), dataIndex: 'run_id' },
          { title: translate('taskId'), dataIndex: 'job_id' },
          { title: translate('trigger'), dataIndex: 'trigger_source', render: (value: string) => value === 'schedule' ? translate('scheduledLabel') : translate('runManually') },
          { title: translate('status'), dataIndex: 'status', render: (value: string) => <Tag color={statusColor(value)}>{statusText()[value] ?? value}</Tag> },
          { title: translate('assetResults'), render: (_, run: CollectionRunRow) => translate('totalSuccessfulFailed', { v0: run.total_assets, v1: run.success_assets, v2: run.failed_assets }) },
          { title: translate('started'), dataIndex: 'started_at', render: formatTime },
          { title: translate('finished'), dataIndex: 'ended_at', render: formatTime },
          { title: translate('actions'), render: (_, run: CollectionRunRow) => <Button size="small" onClick={() => void openRunDetail(run)}>{run.status === 'failed' || run.status === 'partial_failure' ? translate('failureDetails') : translate('viewDetails')}</Button> },
        ]} />
      </Card>
    </section>
    <Drawer title={detail?.title} width="min(680px, 100vw)" open={Boolean(detail)} onClose={() => setDetail(null)}>{detail?.content}</Drawer>
  </>;
}

function RunDetail({ run }: { run: CollectionRunRow }) {
  return <Descriptions column={1} bordered size="small">
    <Descriptions.Item label={translate('runId')}>{run.run_id}</Descriptions.Item>
    <Descriptions.Item label={translate('taskId')}>{run.job_id}</Descriptions.Item>
    <Descriptions.Item label={translate('status')}><Tag color={statusColor(run.status)}>{statusText()[run.status] ?? run.status}</Tag></Descriptions.Item>
    <Descriptions.Item label={translate('trigger')}>{run.trigger_source === 'schedule' ? translate('scheduledLabel') : translate('runManually')}</Descriptions.Item>
    <Descriptions.Item label={translate('assetResults')}>{translate('total')} {run.total_assets}{translate('successfulLabel')} {run.success_assets}{translate('failedLabel')} {run.failed_assets}</Descriptions.Item>
    <Descriptions.Item label={translate('started')}>{formatTime(run.started_at)}</Descriptions.Item>
    <Descriptions.Item label={translate('finished')}>{formatTime(run.ended_at)}</Descriptions.Item>
    <Descriptions.Item label={translate('runSummary')}>{runMessage(run)}</Descriptions.Item>
  </Descriptions>;
}
