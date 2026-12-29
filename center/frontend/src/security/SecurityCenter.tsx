import { useEffect, useState } from 'react';
import { Alert, Button, Card, Drawer, Input, Skeleton, Table, Tag, Typography } from 'antd';
import { ArrowRight, Search } from 'lucide-react';
import { EventDetail, type IncidentRow } from '../events/EventApprovalManagement';
import type { ReviewControls } from '../events/RiskReview';
import { useLanguage } from '../i18n';
import { formatChinaTime } from '../time';
import { HostBaselines } from './HostBaselines';
import './security.css';

const statuses = ['recent', 'incomplete', 'stale', 'unassigned', 'not_applicable'] as const;
type Status = typeof statuses[number];
const continuityWarnings = new Set(['gap', 'out_of_order', 'ambiguous', 'interrupted']);
type Entry = {
  asset_id: string;
  status: Status;
  reason: string;
  continuity?: 'initial' | 'unknown' | 'overlap' | 'unchanged' | 'gap' | 'out_of_order' | 'ambiguous' | 'interrupted';
  new_records?: number | null;
  last_observed_at: string | null;
  incident_id: string | null;
};
type Coverage = {
  as_of: string;
  identity: {
    window_minutes: number;
    continuity_warnings?: number;
    applicable: number;
    coverage_percent: number | null;
    counts: Record<Status, number>;
    assets: Entry[];
  };
};
type Props = ReviewControls & {
  request: <T>(url: string, options?: RequestInit) => Promise<T>;
  assets: Array<{ asset_id: string; hostname: string }>;
  incidents: IncidentRow[];
  loading: boolean;
  onOpen: (section: 'collection' | 'incidents') => void;
};

type SecurityProps = Props & {
  baselines: boolean;
  onCreateBaseline: (assetId?: string) => void;
};

export function SecurityCenter(props: SecurityProps) {
  if (!props.baselines) return <IdentityCoverage {...props} />;
  return <HostBaselines request={props.request} assets={props.assets} loading={props.loading}
    canReview={props.canReview} onCreate={props.onCreateBaseline} onInspect={() => props.onOpen('collection')} />;
}

function IdentityCoverage({ request, assets, incidents, loading, onOpen, canReview, runAction }: Props) {
  const { t } = useLanguage();
  const [coverage, setCoverage] = useState<Coverage | null>(null);
  const [failed, setFailed] = useState(false);
  const [status, setStatus] = useState<Status | 'all' | 'warnings'>('all');
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<string>();
  const [reload, setReload] = useState(0);

  useEffect(() => {
    if (loading) return;
    const controller = new AbortController();
    setFailed(false);
    setCoverage(null);
    request<Coverage>('/api/security/coverage', { signal: controller.signal, cache: 'no-store' })
      .then((data) => {
        if (!controller.signal.aborted) {
          if (data.identity?.assets) setCoverage(data);
          else setFailed(true);
        }
      })
      .catch(() => { if (!controller.signal.aborted) setFailed(true); });
    return () => controller.abort();
  }, [request, loading, reload]);

  if (failed) return <Alert type="warning" showIcon message={t('securityFailed')}
    action={<Button onClick={() => setReload((n) => n + 1)}>{t('refresh')}</Button>} />;
  if (!coverage || loading) return <Card><Skeleton active /></Card>;

  const { identity } = coverage;
  const names = new Map(assets.map((asset) => [asset.asset_id, asset.hostname]));
  const detail = incidents.find((incident) => incident.incident_id === selected);
  const term = query.trim().toLowerCase();
  const rows = identity.assets.filter((entry) =>
    (status === 'all' || entry.status === status
      || (status === 'warnings' && continuityWarnings.has(entry.continuity || '')))
    && [entry.asset_id, names.get(entry.asset_id)].some((name) => name?.toLowerCase().includes(term)));
  return <section className="security-center">
    <Card>
      <div className="security-head">
        <div>
          <Typography.Title level={5}>{t('identityCoverage')}</Typography.Title>
          <Typography.Text type="secondary">{t('updated', { time: formatChinaTime(coverage.as_of) })}</Typography.Text>
        </div>
        <Button onClick={() => onOpen('collection')}>{t('manageInspections')}<ArrowRight size={15} /></Button>
      </div>
      <div className="security-ratio">
        <strong>{identity.coverage_percent == null ? '—' : `${identity.coverage_percent}%`}</strong>
        <span>{t('identityRatio', { total: identity.applicable, recent: identity.counts.recent })}</span>
      </div>
      <div className="coverage-track" aria-hidden="true">
        {statuses.filter((key) => key !== 'not_applicable' && identity.counts[key]).map((key) =>
          <span key={key} data-status={key} style={{ flex: identity.counts[key] }} />)}
      </div>
      <Typography.Text type="secondary">{t('identityCaption', { n: identity.window_minutes })}</Typography.Text>
      {!!identity.continuity_warnings && <div className="coverage-note">
        <Typography.Text type="warning">{t('continuityWarning', { n: identity.continuity_warnings })}</Typography.Text>
        <span>{t('continuityAdvice')}</span>
      </div>}
    </Card>
    <Card>
      <div className="security-head">
        <Typography.Title level={5}>{t('identityEvidence')}</Typography.Title>
        <Input allowClear prefix={<Search size={15} />} value={query} placeholder={t('evidenceFilter')}
          aria-label={t('evidenceFilter')} onChange={(event) => setQuery(event.target.value)} />
      </div>
      <div className="coverage-filters">
        {(['all', ...statuses] as const).map((key) =>
          <button key={key} type="button" aria-pressed={status === key} onClick={() => setStatus(key)}>
            {key !== 'all' && <i data-status={key} />}
            {key === 'all' ? t('allHosts') : t('coverage_' + key)}
            <strong>{key === 'all' ? identity.assets.length : identity.counts[key]}</strong>
          </button>)}
        {!!identity.continuity_warnings && <button type="button" aria-pressed={status === 'warnings'}
          onClick={() => setStatus('warnings')}>
          {t('continuityFilter')}<strong>{identity.continuity_warnings}</strong>
        </button>}
      </div>
      <Table<Entry> rowKey="asset_id" size="small" dataSource={rows} pagination={{ hideOnSinglePage: true }}
        scroll={{ x: 840 }} columns={[
          { title: t('evidenceAsset'), dataIndex: 'asset_id', width: 165, render: (id: string) =>
            <div className="coverage-asset">{names.get(id) || id}
              {names.get(id) && names.get(id) !== id && <Typography.Text type="secondary">{id}</Typography.Text>}
            </div> },
          { title: t('identityEvidence'), dataIndex: 'status', width: 162, render: (value: Status) =>
            <Tag color={value === 'recent' ? 'blue' : value === 'not_applicable' ? 'default' : 'gold'}>{t('coverage_' + value)}</Tag> },
          { title: t('lastAuthentication'), dataIndex: 'last_observed_at', width: 171, render: formatChinaTime },
          { title: t('coverageReason'), dataIndex: 'reason', render: (reason: string, row) =>
            <div className="coverage-asset">
              <span>{t('reason_' + reason)}</span>
              {row.continuity && row.continuity !== 'unknown' &&
                <Typography.Text type={continuityWarnings.has(row.continuity) ? 'warning' : 'secondary'}>
                  {t('continuity_' + row.continuity, { n: row.new_records ?? 0 })}
                </Typography.Text>}
            </div> },
          { title: t('nav_incidents'), width: 162, render: (_, row) => row.incident_id
            ? <Button type="link" size="small" onClick={() => incidents.some((i) => i.incident_id === row.incident_id)
                ? setSelected(row.incident_id!) : onOpen('incidents')}>{t('securityLoadDetail')}</Button> : '—' },
        ]} />
    </Card>
    <Drawer title={t('investigation')} width="min(680px, 100vw)" open={Boolean(detail)} onClose={() => setSelected(undefined)}>
      {detail && <EventDetail incident={detail} request={request}
        canReview={canReview} runAction={runAction} onSaved={() => setSelected(undefined)} />}
    </Drawer>
  </section>;
}
