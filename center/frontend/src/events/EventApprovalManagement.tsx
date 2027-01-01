import { useEffect, useRef, useState } from 'react';
import { Alert, Button, Card, Descriptions, Drawer, Space, Statistic, Table, Tag } from 'antd';
import type { BriefIncident } from '../overview/OperationsBrief';
import { formatChinaTime } from '../time';
import { useLanguage, translate } from '../i18n';
import { ReviewApproval, ReconcileAction, uncertainSummary } from './ApprovalReview';
import { LoginChecks, type LoginCorrelation } from './LoginChecks';
import { RiskReview, riskStates, type ReviewControls, type ReviewSummary } from './RiskReview';

type ApiRequest = <T>(url: string, options?: RequestInit) => Promise<T>;

type LoginReview = {
  finding: 'failure_only' | 'login_after_failure' | 'privilege_change_after_login';
  window_minutes: number;
  missing_time: number;
  timeline: Array<{
    kind: 'failure' | 'success' | 'privilege_change';
    occurred_at: string;
    evidence_id: string;
  }>;
  same_source_assets?: number;
  correlation?: LoginCorrelation;
};

type DiagnosisProgress = {
  state: 'queued' | 'running' | 'observing' | 'failed' | 'budget_exhausted' | 'unavailable';
  model_calls: number;
  max_model_calls: number;
  followup_round: number;
  max_followup_rounds: number;
};

function isAnalyzing(row: IncidentRow) {
  return row.latest_analysis?.status === 'queued' ||
    ['queued', 'running', 'observing'].includes(row.diagnosis?.state ?? '');
}

export type IncidentRow = {
  diagnosis?: DiagnosisProgress;
  risk_review?: ReviewSummary;
  evidence_revision?: number;
  login_investigation?: LoginReview;
  incident_id: string;
  title: string;
  severity: string;
  status: string;
  asset_ids: string[];
  evidence: unknown[] | { rule_id?: string };
  latest_analysis?: LatestAnalysis;
};

export type LatestAnalysis = {
  analysis_id: string;
  status?: 'queued' | 'completed';
  summary: string;
  severity: string;
  confidence?: number | null;
  possible_causes: unknown[];
  evidence: unknown[];
  evidence_gaps?: string[];
  investigation_metrics?: { latency_ms: number; session_model_calls: number; round: number; total_tokens?: number };
  suggested_actions: unknown[];
  recommended_playbooks: Array<{ playbook_id?: string; risk_level?: string }>;
  need_human_approval: boolean;
  approval_required: boolean;
  created_at: string;
};

export type ApprovalRow = {
  approval_request_id: string;
  incident_id: string;
  playbook_id?: string | null;
  capability_id?: string | null;
  risk_level: string;
  status: string;
  channel_id: string;
  approval_group: string;
  params: Record<string, unknown>;
  requested_by_user_id?: number | null;
  review_hash?: string;
  review_target?: { hostname: string; ip: string; port: number; asset_id: string } | null;
  review_expires_at?: string | null;
  evidence_revision?: number | null;
  playbook_sha256?: string | null;
  plan_id?: string | null;
  plan_hash?: string | null;
  policy_version?: string | null;
  policy_hash?: string | null;
};

export type ActionRunRow = {
  action_run_id: string;
  approval_request_id: string;
  status: string;
  stdout?: string | null;
  stderr?: string | null;
  exit_code?: number | null;
  verification_result?: { status: string; summary?: string; execution_confirmed?: boolean; unconfirmed_phase?: string; checks?: Array<{ name: string; status: string; message: string }> };
  session_id?: string | null;
  plan_id?: string | null;
  grant_id?: string | null;
  result_summary?: {
    status?: string;
    check_count?: number;
    verification_status?: string;
    checks?: Array<{ name?: string; status?: string }>;
    filesystems?: Array<Record<string, string>>;
    directory_entries?: string[];
    command_count?: number;
    command_results?: Array<{
      command_hash?: string;
      stdout?: string;
      stderr?: string;
      exit_code?: number;
    }>;
    error_category?: string;
    tool_invoked?: boolean;
  };
  output_redacted?: boolean;
};

type SharedProps = {
  role: 'system_admin' | 'operations_user';
  loading: boolean;
  working: boolean;
  request: ApiRequest;
  runAction: (successMessage: string, action: () => Promise<unknown>, refresh?: boolean) => Promise<unknown>;
};

type EventProps = SharedProps & {
  focus?: BriefIncident;
  incidents: IncidentRow[];
  openCount: number;
  highCount: number;
  aiCount: number;
  onCreateApproval: (incident: IncidentRow) => void;
};

type ApprovalProps = SharedProps & {
  approvals: ApprovalRow[];
  actionRuns: ActionRunRow[];
  pendingCount: number;
  successRate: number;
};

const statusText = (): Record<string, string> => ({
  open: translate('open'), resolved: translate('resolved'), pending: translate('pendingApproval'), approved: translate('approved'), rejected: translate('rejected'),
  uncertain: translate('uncertainResultDoNotRepeatTheAction'),
  queued: translate('queued'), running: translate('running'), success: translate('successful'), failed: translate('failed'), cancelled: translate('cancelled'), partial_failure: translate('partiallyFailed'),
});
const severityText = (): Record<string, string> => ({ critical: translate('critical'), high: translate('high'), medium: translate('medium'), low: translate('low') });

function postBody(body: unknown): RequestInit {
  return { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
}

function statusColor(value: string) {
  if (value === 'success' || value === 'approved' || value === 'resolved') return 'green';
  if (value === 'uncertain' || value === 'failed' || value === 'rejected') return 'red';
  if (value === 'pending' || value === 'partial_failure') return 'gold';
  return 'blue';
}

function severityColor(value: string) {
  if (value === 'critical' || value === 'high') return 'red';
  if (value === 'medium') return 'gold';
  return 'blue';
}

function aiAnalysisStatus(analysis?: LatestAnalysis) {
  if (!analysis) return { color: 'default', label: translate('notAnalyzed') };
  if (analysis.status === 'queued') return { color: 'processing', label: translate('analyzing') };
  if (analysis.approval_required) return { color: 'gold', label: translate('readyForApproval') };
  return { color: 'green', label: translate('noApprovalNeeded') };
}

function listText(items: unknown[]) {
  const text = items.map((item) => {
    if (typeof item === 'string') return item;
    if (item && typeof item === 'object') {
      const value = item as Record<string, unknown>;
      return String(value.summary ?? value.title ?? value.name ?? value.message ?? value.reason ?? value.playbook_id ?? '');
    }
    return String(item);
  }).filter(Boolean);
  return text.length ? text.join('；') : translate('none');
}

function Hypotheses({ analysis }: { analysis: LatestAnalysis }) {
  const citations = new Map<string, string>();
  for (const item of analysis.evidence) {
    if (!item || typeof item !== 'object') continue;
    const { evidence_id, summary } = item as Record<string, unknown>;
    if (typeof evidence_id === 'string' && typeof summary === 'string') citations.set(evidence_id, summary);
  }
  const refs = (ids: unknown) => Array.isArray(ids) && ids.length ? ids.map(id =>
    <div key={id}><code>{id}</code> {citations.get(id) ?? translate('causeUnavailable')}</div>
  ) : translate('none');
  if (!analysis.possible_causes.length) return <>{translate('none')}</>;
  return <Space direction="vertical" className="full-width" style={{ overflowWrap: 'anywhere' }}>
    {analysis.possible_causes.map((item, index) => {
      const cause = item as Record<string, unknown> | null;
      return <div key={index}>
        <strong>{listText([item])}</strong>
        {Array.isArray(cause?.supporting_evidence_ids) && <>
          <div><b>{translate('causeSupport')}</b> {refs(cause.supporting_evidence_ids)}</div>
          <div><b>{translate('causeCounter')}</b> {refs(cause.counter_evidence_ids)}</div>
          {typeof cause.alternative_explanation === 'string' &&
            <div><b>{translate('causeAlternative')}</b> {cause.alternative_explanation}</div>}
        </>}
      </div>;
    })}
  </Space>;
}

function JsonDetail({ value }: { value: unknown }) {
  return <pre className="code-block">{JSON.stringify(value, null, 2)}</pre>;
}

function InvestigationDownload({ id, revision }: { id: string; revision: number }) {
  const { t } = useLanguage();
  const [status, setStatus] = useState<'loading' | 'reviewStale' | 'investigationExportFailed'>();
  const current = useRef<AbortController>();
  const url = `/api/incidents/${encodeURIComponent(id)}/investigation/export?revision=${revision}&locale=both`;
  useEffect(() => () => current.current?.abort(), [url]);

  async function download() {
    if (current.current) return;
    const controller = new AbortController();
    current.current = controller;
    setStatus('loading');
    try {
      const response = await fetch(url, { cache: 'no-store', signal: controller.signal, mode: 'same-origin' });
      if (response.status === 401) window.dispatchEvent(new Event('smartops-auth-expired'));
      if (response.status === 409) {
        setStatus('reviewStale');
        return;
      }
      if (!response.ok || !response.headers.get('Content-Type')?.startsWith('text/html') ||
        !response.headers.get('Content-Disposition')?.startsWith('attachment;')) {
        setStatus('investigationExportFailed');
        return;
      }
      const report = await response.blob();
      if (controller.signal.aborted) return;
      const link = document.createElement('a');
      link.href = URL.createObjectURL(report);
      link.download = `wardfinch-sign-in-r${revision}-both.html`;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
      setStatus(undefined);
    } catch {
      if (!controller.signal.aborted) setStatus('investigationExportFailed');
    } finally {
      current.current = undefined;
    }
  }

  return <>
    <Button className="investigation-export" size="small" href={url} loading={status === 'loading'}
      onClick={event => { event.preventDefault(); void download(); }}>{t('downloadInvestigation')}</Button>
    {status && status !== 'loading' && <p role="alert">{t(status)}</p>}
  </>;
}

function LoginInvestigation({ incident, request }: { incident: IncidentRow; request: ApiRequest }) {
  const { t } = useLanguage();
  const { incident_id, evidence_revision, login_investigation: review } = incident;
  const [scope, setScope] = useState<LoginReview | 'reviewStale' | 'reviewUnavailable'>();
  useEffect(() => {
    setScope(undefined);
    if (!review || !evidence_revision || !review.timeline.length) return;
    const controller = new AbortController();
    request<IncidentRow>(`/api/incidents/${encodeURIComponent(incident_id)}`, {
      signal: controller.signal, cache: 'no-store',
    }).then((row) => {
      if (controller.signal.aborted) return;
      if (row.incident_id !== incident_id || row.evidence_revision !== evidence_revision) {
        setScope('reviewStale');
        return;
      }
      const result = row.login_investigation;
      setScope(result?.same_source_assets !== undefined ? result : 'reviewUnavailable');
    }).catch(() => {
      if (!controller.signal.aborted) setScope('reviewUnavailable');
    });
    return () => controller.abort();
  }, [request, incident_id, evidence_revision, review]);
  if (!review) return null;
  return <Card size="small" title={t('investigation')} className="login-investigation">
    <Alert showIcon type={review.finding === 'failure_only' ? 'info' : 'warning'}
      message={t(review.finding)} description={t('reviewAdvice')} />
    <h3>{t('evidenceTimeline')}</h3>
    <p>{t('reviewWindow', { n: review.window_minutes })}</p>
    {review.timeline.length ? <ol>
      {review.timeline.map((step) => <li key={step.evidence_id}>
        <time dateTime={step.occurred_at}>{formatChinaTime(step.occurred_at)}</time>
        <strong>{t('step_' + step.kind)}</strong>
        <code>{step.evidence_id}</code>
      </li>)}
    </ol> : <p>{t('reviewUnknown')}</p>}
    {review.missing_time > 0 && <p>{t('reviewGaps', { n: review.missing_time })}</p>}
    {scope && <p role="status">{typeof scope === 'string' ? t(scope) : t('reviewCross', { n: scope.same_source_assets })}</p>}
    {typeof scope === 'object' && scope.correlation && <LoginChecks summary={scope.correlation} />}
    {evidence_revision && scope !== 'reviewStale' ?
      <InvestigationDownload id={incident_id} revision={evidence_revision} /> : null}
  </Card>;
}

export function EventDetail({ incident, request, canReview, runAction, onSaved }: ReviewControls & {
  incident: IncidentRow; request: ApiRequest; onSaved: () => void;
}) {
  const { t } = useLanguage();
  const progress = incident.diagnosis;
  const waiting = incident.latest_analysis?.status === 'queued';
  const analysis = waiting ? undefined : incident.latest_analysis;
  const metrics = analysis?.investigation_metrics;
  const status = aiAnalysisStatus(analysis);
  return <Space direction="vertical" size={16} className="full-width">
    <Descriptions bordered size="small" column={1}>
      <Descriptions.Item label={translate('incidentId')}>{incident.incident_id}</Descriptions.Item>
      <Descriptions.Item label={translate('riskLevel')}><Tag color={severityColor(incident.severity)}>{severityText()[incident.severity] ?? incident.severity}</Tag></Descriptions.Item>
      <Descriptions.Item label={translate('incidentStatus')}><Tag color={statusColor(incident.status)}>{statusText()[incident.status] ?? incident.status}</Tag></Descriptions.Item>
      <Descriptions.Item label={translate('relatedAssets')}>{incident.asset_ids.join('，') || translate('none')}</Descriptions.Item>
    </Descriptions>
    {!analysis && (waiting || progress) && <Alert showIcon role="status"
      type={isAnalyzing(incident) ? 'info' : 'warning'}
      message={waiting ? translate('aiAnalysisInProgress') : t('diagnosis_' + progress?.state)}
      description={<>
        <div>{t('diagnosisNote_' + (progress?.state ?? 'queued'))}</div>
        {progress && <div>{t('diagnosisUsage', { used: progress.model_calls, limit: progress.max_model_calls,
          round: progress.followup_round, rounds: progress.max_followup_rounds })}</div>}
      </>}
    />}
    {incident.login_investigation && <LoginInvestigation
      key={incident.incident_id + ':' + incident.evidence_revision} incident={incident} request={request}
    />}
    {incident.risk_review && <RiskReview key={incident.incident_id} incidentId={incident.incident_id}
      summary={incident.risk_review} request={request} canReview={canReview} runAction={runAction} onSaved={onSaved} />}
    {analysis ? <>
      <Alert
        type={analysis.approval_required || analysis.evidence_gaps?.length ? 'warning' : 'success'}
        showIcon
        message={analysis.approval_required ? translate('aiRecommendsAnActionHumanApprovalIs') : translate('aiAnalysisCompleteNoApprovalIsCurrently')}
        description={analysis.summary}
      />
      <Descriptions bordered size="small" column={1} title={translate('aiAnalysisResults')}>
        <Descriptions.Item label={translate('analyzed')}>{formatChinaTime(analysis.created_at)}</Descriptions.Item>
        <Descriptions.Item label={translate('aiRiskAssessment')}><Tag color={severityColor(analysis.severity)}>{severityText()[analysis.severity] ?? analysis.severity}</Tag></Descriptions.Item>
        <Descriptions.Item label={translate('confidence')}>{analysis.confidence === null || analysis.confidence === undefined ? translate('none') : `${Math.round(analysis.confidence * 100)}%`}</Descriptions.Item>
        <Descriptions.Item label={translate('possibleCauses')}><Hypotheses analysis={analysis} /></Descriptions.Item>
        {!!analysis.evidence_gaps?.length && <Descriptions.Item label={translate('causeGaps')}>{listText(analysis.evidence_gaps)}</Descriptions.Item>}
        {metrics && <Descriptions.Item label={translate('analysisEffort')}>
          {translate('analysisCalls', { count: metrics.session_model_calls, round: metrics.round })} · {metrics.latency_ms} ms
          {metrics.total_tokens != null && ' · ' + translate('analysisTokens', { count: metrics.total_tokens })}
        </Descriptions.Item>}
        <Descriptions.Item label={translate('recommendations')}>{listText(analysis.suggested_actions)}</Descriptions.Item>
        <Descriptions.Item label={translate('suggestedActions')}>{analysis.recommended_playbooks.length ? analysis.recommended_playbooks.map((item) => item.playbook_id).filter(Boolean).join('，') : translate('none')}</Descriptions.Item>
        <Descriptions.Item label={translate('approvalAssessment')}><Tag color={status.color}>{status.label}</Tag></Descriptions.Item>
      </Descriptions>
    </> : !waiting && !progress && <Alert type="info" showIcon message={translate('noAiAnalysisYet')} description={translate('analysisResultsRecommendationsAndApprovalRequirementsWill')} />}
  </Space>;
}

export function EventCenter({ incidents, focus, openCount, highCount, aiCount, role, loading, working, request, runAction, onCreateApproval }: EventProps) {
  const canManage = role === 'system_admin' || role === 'operations_user';
  const priority = (row: IncidentRow) => row.status === 'open'
    ? (['critical', 'high', 'medium', 'low'].indexOf(row.severity) + 1 || 5) : 6;
  const ordered = [...incidents].sort((a, b) => priority(a) - priority(b));
  const { t } = useLanguage();
  const [detail, setDetail] = useState<{ title: 'incidentDetails' | 'aiAnalysisLabel'; incident: IncidentRow } | null>(null);
  const handled = useRef<BriefIncident>();
  const [changed, setChanged] = useState(false);
  useEffect(() => {
    if (!focus || loading || handled.current === focus) return;
    handled.current = focus;
    const row = incidents.find((item) => item.incident_id === focus.id);
    if (!row || row.status !== 'open' || row.evidence_revision !== focus.revision) {
      setChanged(true);
      return;
    }
    setDetail({ title: 'incidentDetails', incident: row });
  }, [focus, loading, incidents]);

  function title(row: IncidentRow) {
    const rule = !Array.isArray(row.evidence) && row.evidence?.rule_id;
    return rule && /^[a-z0-9_]+$/.test(rule) ? t('rule_' + rule, { defaultValue: row.title }) : row.title;
  }
  // While a queued analysis is open in the drawer, poll the incident list and
  // swap in the completed analysis once it lands. Polls reschedule with
  // setTimeout (never setInterval) so a slow fetch cannot overlap the next.
  useEffect(() => {
    if (!detail || !isAnalyzing(detail.incident)) return;
    let cancelled = false;
    let timer: number | undefined;
    const poll = async () => {
      try {
        const rows = await request<{ items: IncidentRow[] }>('/api/incidents');
        const updated = rows.items.find((row) => row.incident_id === detail.incident.incident_id);
        if (!cancelled && updated && (updated.latest_analysis || updated.diagnosis ||
          updated.status !== 'open' || updated.evidence_revision !== detail.incident.evidence_revision)) {
          setDetail({ title: detail.title, incident: updated });
          return;
        }
      } catch {
        // transient fetch failure — keep polling
      }
      if (!cancelled) timer = window.setTimeout(poll, 5000);
    };
    timer = window.setTimeout(poll, 5000);
    return () => {
      cancelled = true;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [detail, request]);
  return <>
    {changed && <Alert type="warning" showIcon closable message={t('briefChanged')} />}
    <div className="summary-grid">
      <Card size="small" loading={loading}><Statistic title={translate('totalIncidents')} value={incidents.length} /></Card>
      <Card size="small" loading={loading}><Statistic title={translate('openIncidents')} value={openCount} /></Card>
      <Card size="small" loading={loading}><Statistic title={translate('highRiskIncidents')} value={highCount} /></Card>
      <Card size="small" loading={loading}><Statistic title={translate('aiAnalysis')} value={aiCount} /></Card>
    </div>
    <section className="single-panel">
      <Card title={translate('incidentList')} size="small" loading={loading}>
        <Table rowKey="incident_id" size="small" pagination={{ pageSize: 15, hideOnSinglePage: true }} dataSource={ordered} columns={[
          { title: translate('title'), render: (_, row: IncidentRow) => title(row) },
          { title: translate('severity'), dataIndex: 'severity', render: (value: string) => <Tag color={severityColor(value)}>{severityText()[value] ?? value}</Tag> },
          { title: translate('status'), dataIndex: 'status', render: (value: string) => <Tag color={statusColor(value)}>{statusText()[value] ?? value}</Tag> },
          { title: t('riskFollowUp'), filters: riskStates.map(value => ({ text: t('riskState_' + value), value })),
            onFilter: (value, row) => row.risk_review?.state === value,
            render: (_, row: IncidentRow) => row.risk_review
              ? <div>{t('riskState_' + row.risk_review.state)}
                {row.risk_review.cause && <div><Tag color="gold">{t('riskFlag_' + row.risk_review.cause)}</Tag></div>}</div>
              : '—' },
          { title: translate('aiAssessment'), dataIndex: 'latest_analysis', render: (value: LatestAnalysis | undefined, row: IncidentRow) => {
            if (row.diagnosis && !value) return <Tag color={isAnalyzing(row) ? 'processing' : 'gold'}>{t('diagnosis_' + row.diagnosis.state)}</Tag>;
            const status = aiAnalysisStatus(value);
            return <Tag color={status.color}>{status.label}</Tag>;
          } },
          { title: translate('relatedAssets'), dataIndex: 'asset_ids', render: (value: string[]) => value?.join('，') || '-' },
          { title: translate('actions'), render: (_, row: IncidentRow) => <Space size={6} wrap>
            <Button size="small" onClick={() => setDetail({ title: 'incidentDetails', incident: row })}>{translate('viewDetails')}</Button>
            {canManage && row.status === 'open' && !row.diagnosis ? <Button size="small" loading={working} onClick={() => runAction(translate('analysisReceived'), async () => {
              const result = await request<LatestAnalysis>(`/api/incidents/${row.incident_id}/analyze`, postBody({ data_policy: 'strict' }));
              setDetail({ title: 'aiAnalysisLabel', incident: { ...row, latest_analysis: result } });
              return result;
            })}>{translate('aiAnalysis')}</Button> : null}
            {canManage && row.status === 'open' && row.latest_analysis?.approval_required ? <Button size="small" type="primary" onClick={() => onCreateApproval(row)}>{translate('requestApproval')}</Button> : null}
          </Space> },
        ]} />
      </Card>
    </section>
    <Drawer title={detail && translate(detail.title, { v0: title(detail.incident) })} width="min(680px, 100vw)" open={Boolean(detail)} onClose={() => setDetail(null)}>{detail ? <EventDetail incident={detail.incident} request={request}
      canReview={role === 'system_admin'} runAction={runAction} onSaved={() => setDetail(null)} /> : null}</Drawer>
  </>;
}

export function ApprovalCenter({ approvals, actionRuns, pendingCount, successRate, role, loading, working, request, runAction }: ApprovalProps) {
  const canManage = role === 'system_admin';
  const now = Date.now();
  const deadline = (row: ApprovalRow) => {
    const expires = Date.parse(row.review_expires_at || '');
    return row.status === 'pending' && expires > now ? expires : Number.MAX_SAFE_INTEGER;
  };
  const reviews = [...approvals].sort((a, b) => deadline(a) - deadline(b));
  const actions = [...actionRuns].sort((a, b) => Number(b.status === 'uncertain') - Number(a.status === 'uncertain'));
  const [detail, setDetail] = useState<{ title: string; content: React.ReactNode } | null>(null);
  return <>
    <div className="summary-grid">
      <Card size="small" loading={loading}><Statistic title={translate('totalApprovals')} value={approvals.length} /></Card>
      <Card size="small" loading={loading}><Statistic title={translate('pendingApproval')} value={pendingCount} /></Card>
      <Card size="small" loading={loading}><Statistic title={translate('executionHistory')} value={actionRuns.length} /></Card>
      <Card size="small" loading={loading}><Statistic title={translate('executionSuccessRate')} value={successRate} suffix="%" /></Card>
    </div>
    <section className="workbench">
      <Card title={translate('approvalRequests')} size="small" loading={loading}>
        <Table rowKey="approval_request_id" size="small" pagination={{ pageSize: 10, hideOnSinglePage: true }} dataSource={reviews} columns={[
          { title: translate('approvalId'), dataIndex: 'approval_request_id' },
          { title: translate('executionTool'), render: (_, row: ApprovalRow) => <>{row.capability_id || row.playbook_id}<br />
            {row.review_target?.hostname} <Tag>{row.risk_level}</Tag></> },
          { title: translate('status'), dataIndex: 'status', render: (value: string) => <Tag color={statusColor(value)}>{statusText()[value] ?? value}</Tag> },
          { title: translate('actions'), render: (_, row: ApprovalRow) => <Space size={6} wrap>
            <Button size="small" onClick={() => setDetail({ title: translate('approvalDetails', { v0: row.approval_request_id }), content: <JsonDetail value={row} /> })}>{translate('viewDetails')}</Button>
            {canManage && row.status === 'pending' && <ReviewApproval row={row} request={request} working={working} runAction={runAction} />}
          </Space> },
        ]} />
      </Card>
      <Card title={translate('executionHistory')} size="small" loading={loading}>
        <Table rowKey="action_run_id" size="small" pagination={{ pageSize: 10, hideOnSinglePage: true }} dataSource={actions} columns={[
          { title: translate('executionId'), dataIndex: 'action_run_id' },
          { title: translate('approvalId'), dataIndex: 'approval_request_id' },
          { title: translate('status'), dataIndex: 'status', render: (value: string) => <Tag color={statusColor(value)}>{statusText()[value] ?? value}</Tag> },
          { title: translate('verification'), render: (_, row: ActionRunRow) => row.status === 'uncertain'
            ? uncertainSummary(row) : row.verification_result?.summary || '—' },
          { title: translate('actions'), render: (_, row: ActionRunRow) => <Space size={6} wrap>
            <Button size="small" onClick={() => setDetail({ title: translate('executionDetails', { v0: row.action_run_id }), content: renderActionRunDetail(row) })}>{translate('viewDetails')}</Button>
            {canManage && row.status === 'uncertain' && <ReconcileAction row={row}
              approval={approvals.find(item => item.approval_request_id === row.approval_request_id)}
              request={request} working={working} runAction={runAction} />}
          </Space> },
        ]} />
      </Card>
    </section>
    <Drawer title={detail?.title} width="min(680px, 100vw)" open={Boolean(detail)} onClose={() => setDetail(null)}>{detail?.content}</Drawer>
  </>;
}

function renderActionRunDetail(row: ActionRunRow) {
  const checks = row.verification_result?.checks ?? [];
  const failedCheck = checks.find((check) => check.status !== 'success');
  const failureReason = row.status === 'success' ? translate('none') : (failedCheck?.message || row.stderr || translate('executionFailedReviewTheErrorOutputAnd'));
  return <Space direction="vertical" size={14} className="full-width">
    <Card title={translate('detailsLabel')} size="small"><Descriptions bordered size="small" column={1}>
      <Descriptions.Item label={translate('executionId')}>{row.action_run_id}</Descriptions.Item>
      <Descriptions.Item label={translate('approvalId')}>{row.approval_request_id}</Descriptions.Item>
      <Descriptions.Item label={translate('status')}><Tag color={statusColor(row.status)}>{statusText()[row.status] ?? row.status}</Tag></Descriptions.Item>
      <Descriptions.Item label={translate('exitCode')}>{row.exit_code ?? '-'}</Descriptions.Item>
      <Descriptions.Item label={translate('verificationResult')}>{row.verification_result ? <Tag color={statusColor(row.verification_result.status)}>{row.verification_result.summary}</Tag> : translate('unavailable')}</Descriptions.Item>
    </Descriptions></Card>
    {row.status === 'uncertain' ? <Alert type="warning" showIcon message={uncertainSummary(row)} description={translate('verifyNoReplay')} /> :
      <Alert type={row.status === 'success' ? 'success' : 'error'} showIcon message={row.status === 'success' ? translate('executionSucceeded') : translate('reasonForFailure')} description={failureReason} />}
    <Card title={translate('verificationChecks')} size="small"><Table className="verification-check-list" rowKey="name" size="small" pagination={false} dataSource={checks} columns={[
      { title: translate('check'), dataIndex: 'name' },
      { title: translate('checkResult'), dataIndex: 'status', render: (value: string) => <Tag color={statusColor(value)}>{statusText()[value] ?? value}</Tag> },
      { title: translate('description'), dataIndex: 'message' },
    ]} /></Card>
    <section className="action-output"><Card title={translate('standardOutput')} size="small"><pre className="code-block">{row.stdout || translate('none')}</pre></Card><Card title={translate('errorOutput')} size="small"><pre className="code-block">{row.stderr || translate('none')}</pre></Card></section>
    <details><summary>{translate('viewOriginalData')}</summary><JsonDetail value={row} /></details>
  </Space>;
}
