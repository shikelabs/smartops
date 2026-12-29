import { translate } from '../i18n';
import { useEffect, useMemo, useState } from 'react';
import { Alert, Empty, Table, Tag, Typography } from 'antd';
import { formatChinaTime } from '../time';

type ApiRequest = <T>(url: string, options?: RequestInit) => Promise<T>;

export type RelatedCollectionJob = {
  job_id: string;
  name: string;
  asset_ids: string[];
};

export type RelatedCollectionRun = {
  run_id: string;
  job_id: string;
  status: string;
  trigger_source: string;
  started_at?: string | null;
  ended_at?: string | null;
};

export type RelatedIncident = {
  incident_id: string;
  title: string;
  severity: string;
  status: string;
  asset_ids: string[];
};

export type RelatedApproval = {
  approval_request_id: string;
  incident_id: string;
  playbook_id?: string | null;
  capability_id?: string | null;
  status: string;
};

export type RelatedActionRun = {
  action_run_id: string;
  approval_request_id: string;
  status: string;
  verification_result?: { status: string; summary?: string };
};

type OperationRow = {
  audit_id: number;
  created_at: string;
  actor_name: string;
  source: string;
  summary: string;
  result: string;
};

type Props = {
  kind: 'inspection' | 'incident' | 'approval' | 'activity';
  assetId: string;
  collectionJobs: RelatedCollectionJob[];
  collectionRuns: RelatedCollectionRun[];
  incidents: RelatedIncident[];
  approvals: RelatedApproval[];
  actionRuns: RelatedActionRun[];
  request: ApiRequest;
};

const statusText = (): Record<string, string> => ({
  success: translate('successful'), failed: translate('failed'), partial_failure: translate('partiallyFailed'), queued: translate('queued'), running: translate('running'),
  open: translate('open'), resolved: translate('resolved'), pending: translate('pendingApproval'), approved: translate('approved'), rejected: translate('rejected'), cancelled: translate('cancelled'),
});
const severityText = (): Record<string, string> => ({ critical: translate('critical'), high: translate('high'), medium: translate('medium'), low: translate('low') });
const sourceText = (): Record<string, string> => ({ api: translate('administration'), console: translate('console'), im: translate('messaging'), scheduler: translate('scheduledTask'), worker: translate('backgroundTask'), system: translate('system') });

function statusColor(value: string) {
  if (value === 'success' || value === 'approved' || value === 'resolved') return 'green';
  if (value === 'failed' || value === 'rejected') return 'red';
  if (value === 'pending' || value === 'partial_failure') return 'gold';
  return 'blue';
}

function severityColor(value: string) {
  if (value === 'critical' || value === 'high') return 'red';
  if (value === 'medium') return 'gold';
  return 'blue';
}

function formatTime(value?: string | null) {
  return formatChinaTime(value);
}

const empty = () => ((label: string) => <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={translate('noYet', { v0: label })} />);

export function AssetRelatedRecords({ kind, assetId, collectionJobs, collectionRuns, incidents, approvals, actionRuns, request }: Props) {
  const [operations, setOperations] = useState<OperationRow[]>([]);
  const [activityLoading, setActivityLoading] = useState(false);
  const [activityError, setActivityError] = useState<string | null>(null);

  const relatedJobIds = useMemo(
    () => new Set(collectionJobs.filter((job) => job.asset_ids.includes(assetId)).map((job) => job.job_id)),
    [assetId, collectionJobs],
  );
  const relatedCollectionRuns = useMemo(
    () => collectionRuns.filter((run) => relatedJobIds.has(run.job_id)),
    [collectionRuns, relatedJobIds],
  );
  const relatedIncidents = useMemo(
    () => incidents.filter((incident) => incident.asset_ids.includes(assetId)),
    [assetId, incidents],
  );
  const relatedIncidentIds = useMemo(() => new Set(relatedIncidents.map((incident) => incident.incident_id)), [relatedIncidents]);
  const relatedApprovals = useMemo(
    () => approvals.filter((approval) => relatedIncidentIds.has(approval.incident_id)),
    [approvals, relatedIncidentIds],
  );
  const relatedApprovalIds = useMemo(() => new Set(relatedApprovals.map((approval) => approval.approval_request_id)), [relatedApprovals]);
  const relatedActions = useMemo(
    () => actionRuns.filter((action) => relatedApprovalIds.has(action.approval_request_id)),
    [actionRuns, relatedApprovalIds],
  );

  useEffect(() => {
    if (kind !== 'activity') return;
    setActivityLoading(true);
    request<{ items: OperationRow[] }>(`/api/operations?object=${encodeURIComponent(assetId)}&page_size=50`)
      .then((response) => { setOperations(response.items); setActivityError(null); })
      .catch(() => setActivityError(translate('unableToLoadAssetActivityTryAgain')))
      .finally(() => setActivityLoading(false));
  }, [assetId, kind, request]);

  if (kind === 'inspection') {
    return <Table rowKey="run_id" size="small" pagination={{ pageSize: 8, hideOnSinglePage: true }} dataSource={relatedCollectionRuns} locale={{ emptyText: empty()(translate('inspectionHistory')) }} columns={[
      { title: translate('runId'), dataIndex: 'run_id', render: (value: string) => <Typography.Text code>{value}</Typography.Text> },
      { title: translate('task'), dataIndex: 'job_id', render: (value: string) => collectionJobs.find((job) => job.job_id === value)?.name ?? value },
      { title: translate('trigger'), dataIndex: 'trigger_source', render: (value: string) => value === 'schedule' ? translate('scheduled') : translate('manual') },
      { title: translate('status'), dataIndex: 'status', render: (value: string) => <Tag color={statusColor(value)}>{statusText()[value] ?? value}</Tag> },
      { title: translate('started'), dataIndex: 'started_at', render: formatTime },
    ]} />;
  }

  if (kind === 'incident') {
    return <Table rowKey="incident_id" size="small" pagination={{ pageSize: 8, hideOnSinglePage: true }} dataSource={relatedIncidents} locale={{ emptyText: empty()(translate('relatedIncidents')) }} columns={[
      { title: translate('incident'), dataIndex: 'title' },
      { title: translate('severity'), dataIndex: 'severity', render: (value: string) => <Tag color={severityColor(value)}>{severityText()[value] ?? value}</Tag> },
      { title: translate('status'), dataIndex: 'status', render: (value: string) => <Tag color={statusColor(value)}>{statusText()[value] ?? value}</Tag> },
      { title: translate('incidentId'), dataIndex: 'incident_id', render: (value: string) => <Typography.Text code>{value}</Typography.Text> },
    ]} />;
  }

  if (kind === 'approval') {
    const rows = relatedApprovals.map((approval) => ({
      ...approval,
      action: relatedActions.find((action) => action.approval_request_id === approval.approval_request_id),
    }));
    return <Table rowKey="approval_request_id" size="small" pagination={{ pageSize: 8, hideOnSinglePage: true }} dataSource={rows} locale={{ emptyText: empty()(translate('approvalAndExecutionHistory')) }} columns={[
      { title: translate('action'), render: (_, row) => row.capability_id || row.playbook_id || '-' },
      { title: translate('approvalStatus'), dataIndex: 'status', render: (value: string) => <Tag color={statusColor(value)}>{statusText()[value] ?? value}</Tag> },
      { title: translate('executionStatus'), render: (_, row) => row.action ? <Tag color={statusColor(row.action.status)}>{statusText()[row.action.status] ?? row.action.status}</Tag> : '-' },
      { title: translate('verificationResult'), render: (_, row) => row.action?.verification_result?.summary ?? '-' },
    ]} />;
  }

  return <>
    {activityError ? <Alert className="asset-activity-alert" type="warning" showIcon message={activityError} /> : null}
    <Table rowKey="audit_id" size="small" loading={activityLoading} pagination={{ pageSize: 8, hideOnSinglePage: true }} dataSource={operations} locale={{ emptyText: empty()(translate('activity')) }} columns={[
      { title: translate('time'), dataIndex: 'created_at', render: formatTime },
      { title: translate('actor'), dataIndex: 'actor_name' },
      { title: translate('source'), dataIndex: 'source', render: (value: string) => sourceText()[value] ?? value },
      { title: translate('actions'), dataIndex: 'summary' },
      { title: translate('result'), dataIndex: 'result', render: (value: string) => <Tag color={statusColor(value)}>{statusText()[value] ?? value}</Tag> },
    ]} />
  </>;
}
