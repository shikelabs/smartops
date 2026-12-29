import { useEffect, useState } from 'react';
import { Alert, Button, Checkbox, Select, Space, Spin, Tag, Typography } from 'antd';
import { useLanguage } from '../i18n';
import { formatChinaTime } from '../time';

export const riskStates = [
  'investigating', 'confirmed', 'pending_remediation', 'remediating', 'verifying',
  'resolved', 'accepted', 'false_positive', 'waived',
] as const;
type State = typeof riskStates[number];

export type ReviewSummary = {
  version: number;
  evidence_revision: number;
  state: State;
  cause: 'expired' | 'new_evidence' | null;
  expires_at: string | null;
};
type Entry = ReviewSummary & {
  actor_id: number;
  reason: string;
  asset_id: string;
  rule_id: string;
  rule_version: number;
  reviewed_at: string;
  verification_run_id: string | null;
};
type Review = ReviewSummary & {
  next_states: State[];
  verification_run_id: string | null;
  reasons: Partial<Record<State, string>>;
  history: Entry[];
};
export type ReviewControls = {
  canReview: boolean;
  runAction: (message: string, action: () => Promise<unknown>) => Promise<unknown>;
};
type Props = ReviewControls & {
  incidentId: string;
  summary: ReviewSummary;
  request: <T>(url: string, options?: RequestInit) => Promise<T>;
  onSaved: () => void;
};

export function RiskReview({ incidentId, summary, canReview, request, runAction, onSaved }: Props) {
  const { t } = useLanguage();
  const [open, setOpen] = useState(false);
  const [data, setData] = useState<Review>();
  const [next, setNext] = useState<State>();
  const [days, setDays] = useState(7);
  const [confirmed, setConfirmed] = useState(false);
  const [working, setWorking] = useState(false);
  const [problem, setProblem] = useState<string>();
  const [reload, setReload] = useState(0);
  const url = `/api/incidents/${encodeURIComponent(incidentId)}/risk-reviews`;
  const timed = next && ['accepted', 'false_positive', 'waived'].includes(next);

  useEffect(() => {
    if (!open) return;
    const controller = new AbortController();
    setProblem(undefined);
    setData(undefined);
    setNext(undefined);
    setConfirmed(false);
    request<Review>(url, { cache: 'no-store', signal: controller.signal })
      .then(result => {
        if (controller.signal.aborted) return;
        if (!result || !Array.isArray(result.next_states) || !Array.isArray(result.history)) setProblem('riskLoadFailed');
        else if (result.evidence_revision !== summary.evidence_revision) setProblem('riskEvidenceChanged');
        else setData(result);
      })
      .catch(() => { if (!controller.signal.aborted) setProblem('riskLoadFailed'); });
    return () => controller.abort();
  }, [open, reload, request, summary.evidence_revision, url]);

  async function save() {
    if (!canReview || !confirmed || !data || !next || !data.next_states.includes(next) || working) return;
    const body = {
      evidence_revision: data.evidence_revision,
      expected_version: data.version,
      state: next,
      reason: data.reasons[next],
      ...(timed ? { duration_days: days } : {}),
      ...(next === 'resolved' ? { verification_run_id: data.verification_run_id } : {}),
    };
    setWorking(true);
    try {
      const saved = await runAction(t('riskSaved'), () => request(url, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
      }));
      if (saved) onSaved();
      else setProblem('riskSaveFailed');
    } finally {
      setWorking(false);
    }
  }

  const current = data ?? summary;
  return <div className="risk-review">
    <button className="risk-review-heading" type="button" aria-expanded={open}
      onClick={() => setOpen(!open)} disabled={working}>
      <strong>{t('riskFollowUp')}</strong>
      <Tag>{t('riskState_' + current.state)}</Tag>
      <span>{t(open ? 'riskHide' : 'riskShow')}</span>
    </button>
    {current.cause && <p>{t('riskCause_' + current.cause)}</p>}
    {current.expires_at && <p>{t('riskExpires', { time: formatChinaTime(current.expires_at) })}</p>}
    {open && (problem ? <Alert type="warning" showIcon message={t(problem)} action={
      problem !== 'riskEvidenceChanged' && <Button size="small" onClick={() => setReload(n => n + 1)}>
        {t('refresh')}
      </Button>
    } /> : !data ? <Spin /> : <Space direction="vertical" size={12} className="full-width">
      <Typography.Text type="secondary">{t('riskLocalHint', { n: data.evidence_revision })}</Typography.Text>
      {data.state === 'verifying' && <Alert type={data.verification_run_id ? 'info' : 'warning'} showIcon
        message={data.verification_run_id
          ? t('riskVerifiedBy', { run: data.verification_run_id }) : t('riskNeedsCheck')} />}
      {canReview && data.next_states.length > 0 ? <>
        <Space wrap>
          <Select<State> aria-label={t('riskNext')} placeholder={t('riskNext')} value={next}
            disabled={working} style={{ minWidth: 188 }} options={data.next_states.map(value =>
              ({ value, label: t('riskState_' + value) }))}
            onChange={value => { setNext(value); setConfirmed(false); }} />
          {timed && <Select aria-label={t('riskDuration')} value={days} disabled={working}
            options={[1, 7, 30].map(value => ({ value, label: t(value === 1 ? 'riskOneDay' : 'riskDays', { n: value }) }))}
            onChange={value => { setDays(value); setConfirmed(false); }} />}
        </Space>
        {timed && <Typography.Text>{t('riskTimedHint')}</Typography.Text>}
        {next && <>
          <Checkbox checked={confirmed} disabled={working} onChange={event => setConfirmed(event.target.checked)}>
            {t('riskReason_' + data.reasons[next])}
          </Checkbox>
          <Button type="primary" loading={working} disabled={!confirmed} onClick={() => void save()}>{t('riskRecord')}</Button>
        </>}
      </> : data.state !== 'resolved' && <Typography.Text>{t(canReview ? 'riskNotAvailable' : 'riskReadOnly')}</Typography.Text>}
      {data.history.length > 0 && <>
        <strong>{t('riskHistory')}</strong>
        <ol>{data.history.map(entry => <li key={entry.version}>
          <div>{t('riskState_' + entry.state)} · {t('riskReason_' + entry.reason)}</div>
          <div>{t('riskReviewer', { id: entry.actor_id, time: formatChinaTime(entry.reviewed_at), n: entry.evidence_revision })}</div>
          <div>{entry.asset_id} · {entry.rule_id} v{entry.rule_version}
            {entry.verification_run_id && ` · ${entry.verification_run_id}`}</div>
          {entry.expires_at && <div>{t('riskExpires', { time: formatChinaTime(entry.expires_at) })}</div>}
        </li>)}</ol>
      </>}
    </Space>)}
  </div>;
}
