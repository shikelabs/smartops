import { useState, type ReactNode } from 'react';
import { Alert, Button, Drawer, Empty, InputNumber, Modal, Select } from 'antd';
import { ArrowRight, ChevronRight } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { formatChinaTime } from '../time';
import {
  errorKey, Facts, Pages, pageSize, post, Status, useRead, Wait, type Access, type Host,
} from './FleetCore';

type Finding = {
  finding_id: string; asset_id: string; rule_id: string; check_id: string; severity: string; state: string;
  subject: string; revision: number; run_id: string; observed_at: string; until?: string; expired: boolean;
};
type Citation = Pick<Finding, 'run_id' | 'check_id' | 'observed_at'>;
type Detail = Finding & {
  investigation: { support: Citation | null; counter: Citation | null; alternative: string | null };
  facts: Record<string, unknown>; policy: number | null; version: number; review_id: string; actions: string[];
  can_resolve: boolean; verification_run?: string; gaps: Record<string, string>;
  history: { action: string; at: string; reason?: string; until?: string; actor_id: number }[];
  related: Pick<Finding, 'finding_id' | 'asset_id' | 'rule_id' | 'observed_at' | 'run_id'>[]; window_minutes: number;
};
const states = ['open', 'confirmed', 'planned', 'remediating', 'verifying', 'maintenance', 'exception', 'accepted', 'false_positive', 'resolved'];
const levels = ['critical', 'high', 'medium', 'low'];
const reasons = ['known_change', 'planned_work', 'compensating_control', 'business_need', 'incorrect_match'];
const temporary = ['maintenance', 'exception', 'accept', 'false_positive'];
const fields = [
  'window_end', 'requests', 'successes', 'redirects', 'client_errors', 'server_errors', 'denied',
  'limited', 'missing', 'missing_paths', 'kev_cves',
  'threshold', 'samples', 'count', 'window_minutes', 'first', 'last', 'continuity', 'before', 'after', 'previous', 'increase',
  'baseline', 'changes', 'connections', 'mode', 'configured', 'cpu_max', 'memory_max', 'users', 'admins', 'uid_zero',
  'keys', 'root', 'password', 'empty', 'publickey', 'complex', 'firewall', 'loopback', 'specific', 'wildcard',
  'cpu', 'memory', 'disk', 'iowait', 'swap', 'inode', 'load', 'boot_epoch', 'restarts', 'source', 'unknown_time',
  'out_of_order', 'newest', 'advisory_id', 'cves', 'package', 'version', 'compared_version', 'fix', 'arch', 'distro',
  'release', 'kernel', 'support_end', 'installed', 'running', 'state', 'reboot', 'reboot_observed_at', 'unverified_active',
];

export function Evidence({ data }: { data: Record<string, unknown> }) {
  const { t } = useTranslation('inspection');
  const value = (k: string, v: unknown): ReactNode => {
    if (v == null) return '—';
    if (typeof v === 'boolean') return t(v ? 'yes' : 'no');
    if (Array.isArray(v)) return v.map(item => k === 'changes' ?
      t(String(item), { defaultValue: String(item) }) : String(item)).join(' · ') || '—';
    if (k === 'keys' && typeof v === 'object') {
      const file = v as { status: string; mode?: string };
      return file.mode ?? <Status value={file.status} />;
    }
    if (typeof v === 'object') return Object.entries(v).map(([key, item]) =>
      t(key, { defaultValue: key }) + ' ' + String(item)).join(' · ');
    if (['last', 'first', 'newest', 'reboot_observed_at', 'window_end'].includes(k)) return formatChinaTime(String(v));
    if (k === 'boot_epoch') return formatChinaTime(new Date(Number(v) * 1000).toISOString());
    if (['continuity', 'state', 'reboot'].includes(k)) return <Status value={String(v)} />;
    if (['cpu', 'memory', 'disk', 'iowait', 'swap', 'inode', 'threshold', 'cpu_max', 'memory_max'].includes(k))
      return v + '%';
    return String(v);
  };
  return <Facts items={fields.filter(k => Object.prototype.hasOwnProperty.call(data, k))
    .map(k => [t(k === 'running' && Array.isArray(data.sources) && data.sources.includes('declaration')
      ? 'declaredVersion' : k), value(k, data[k])])} />;
}

function Review({ request, admin, row, refresh }: Access & { row: Detail; refresh: () => void }) {
  const { t } = useTranslation('inspection');
  const [action, setAction] = useState('');
  const [hours, setHours] = useState(24);
  const [reason, setReason] = useState('known_change');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const limited = temporary.includes(action);
  const submit = async () => {
    setBusy(true);
    try {
      await request('/api/security/findings/' + row.finding_id + '/review',
        post({ action, review_id: row.review_id, ...(limited ? { hours, reason } : {}) }));
      setAction('');
      refresh();
    } catch (err) { setError(errorKey(err)); setAction(''); }
    finally { setBusy(false); }
  };
  return <>
    {error && <Alert type="warning" showIcon message={t(error)} />}
    {row.state === 'verifying' && (row.can_resolve ?
      <p>{t('verifiedBy')} · <code>{row.verification_run}</code></p> :
      <Alert type="info" showIcon message={t('verificationHint')} />)}
    {admin && <div className="fleet-stack">
      <small>{t('decisionNote')}</small>
      <div className="fleet-actions">{row.actions.map((key, i) =>
        <Button type={i ? 'default' : 'primary'} disabled={busy || !!error} key={key} onClick={() => {
          setAction(key); setHours(24); setReason(key === 'maintenance' ? 'planned_work' : 'known_change');
        }}>{t('action_' + key)}</Button>)}</div>
    </div>}
    <Modal open={!!action} title={action ? t('action_' + action) : ''} onCancel={() => setAction('')}
      okText={t('save')} cancelText={t('cancel')} onOk={submit} confirmLoading={busy} maskClosable={!busy}>
      <div className="fleet-stack">
        <p>{t('rule_' + row.rule_id)} · {t('runVersion', { revision: row.revision, version: row.version })}</p>
        {limited && <>
          <label>{t('reason')}<Select value={reason} onChange={setReason}
            options={reasons.map(value => ({ value, label: t('reason_' + value) }))} /></label>
          <label>{t('duration')}<InputNumber min={1} max={action === 'maintenance' ? 168 : 720} value={hours}
            precision={0} onChange={n => setHours(n ?? 24)} /></label>
        </>}
        {action === 'resolve' && <code>{row.verification_run}</code>}
        <small>{t('decisionNote')}</small>
      </div>
    </Modal>
    {!!row.history.length && <section><h4>{t('decisionHistory')}</h4>
      {row.history.map((event, index) => <div className="fleet-row" key={index}>
        <span>{t('action_' + event.action)} {event.reason && ' · ' + t('reason_' + event.reason)}
          <small>{t('operator')} #{event.actor_id} {event.until && ' · ' + t('expires') + ' ' + formatChinaTime(event.until)}</small></span>
        <small>{formatChinaTime(event.at)}</small>
      </div>)}
    </section>}
  </>;
}

function advice(check: string) {
  if (check.endsWith('_access')) return 'advice_web';
  if (['services', 'resources', 'processes', 'authentication', 'system_events'].includes(check)) return 'advice_' + check;
  return ['packages', 'components', 'platform', 'reboot'].includes(check) ? 'advice_software' : 'advice_configuration';
}

type Props = Access & { hosts: Host[]; onChange: () => void; onHost: (key: string) => void; revision: number };

function FindingDetail({ id, hosts, request, admin, onHost, onChange, revision, select }: Props & {
  id: string; select: (id: string) => void;
}) {
  const { t } = useTranslation('inspection');
  const read = useRead<Detail>(request, '/api/security/findings/' + id, revision);
  const row = read.data;
  const names = new Map(hosts.map(h => [h.asset_id, h.hostname]));
  if (!row) return <Wait read={read} />;
  const { support, counter, alternative } = row.investigation;
  return <div className="fleet-stack">
    <div><Status value={row.severity} /><Status value={row.state} />
      <h3>{t('rule_' + row.rule_id)}</h3>
      <div className="fleet-toolbar"><strong>{names.get(row.asset_id) ?? row.asset_id}
        {row.subject !== 'host' && ' · ' + row.subject}</strong>
        <Button type="link" onClick={() => onHost(row.asset_id)}>{t('inquiry')} <ArrowRight size={14} /></Button>
      </div>
    </div>
    {support ? <section className="fleet-block">
      <div className="fleet-toolbar"><strong>{t('check_' + row.check_id)}</strong>
        <small>{formatChinaTime(support.observed_at)}</small></div>
      <Evidence data={row.facts} />
      <small>{t('runVersion', { revision: row.revision, version: row.version })}
        {row.policy && ' · ' + t('advisoryVersion') + ' ' + row.policy}</small>
      <small>{t('citation')} · <code>{support.run_id}</code></small>
      {alternative && <div><b>{t('alternativeCheck')}</b><p>{t('alternative_' + alternative)}</p></div>}
      {counter && <div><b>{t('counterCheck')}</b><p>{t('counterHint')}</p>
        <small>{formatChinaTime(counter.observed_at)} · <code>{counter.run_id}</code></small></div>}
    </section> : <Alert showIcon type="warning" message={t('missingReceipt')} />}
    <Alert showIcon type="info" message={t('recommended')} description={t(advice(row.check_id))} />
    {Object.keys(row.gaps).length > 0 && <section><h4>{t('unknownEvidence')}</h4>
      <div className="fleet-actions">{Object.entries(row.gaps).map(([key, status]) =>
        <span key={key}>{t('check_' + key)} <Status value={status} /></span>)}</div>
    </section>}
    {!!row.related.length && <section><h4>{t('related')}</h4>
      <small>{t('relationNote', { n: row.window_minutes })}</small>
      {row.related.map(item => <button className="fleet-row" key={item.finding_id} onClick={() => select(item.finding_id)}>
        <span><b>{t('rule_' + item.rule_id)}</b><small>{names.get(item.asset_id) ?? item.asset_id} · {formatChinaTime(item.observed_at)}</small></span>
        <ChevronRight size={16} /></button>)}
    </section>}
    <Review request={request} admin={admin} row={row} refresh={onChange} />
  </div>;
}

export function Findings(props: Props) {
  const { t } = useTranslation('inspection');
  const [id, select] = useState('');
  const [filters, setFilters] = useState({ asset_id: '', severity: '', state: '' });
  const [page, setPage] = useState(1);
  const names = new Map(props.hosts.map(h => [h.asset_id, h.hostname]));
  const query = new URLSearchParams({ limit: String(pageSize), offset: String(pageSize * (page - 1)) });
  Object.entries(filters).forEach(([key, value]) => { if (value) query.set(key, value); });
  const read = useRead<{ items: Finding[]; total: number }>(props.request, '/api/security/findings?' + query, props.revision);
  const choices = (values: string[], empty: string) => ['', ...values].map(value => ({
    value, label: t(value ? 'status_' + value : empty),
  }));
  const filter = (key: keyof typeof filters) => (value: string) => { setFilters({ ...filters, [key]: value }); setPage(1); };
  return <>
    <div className="fleet-controls">
      <Select aria-label={t('allHosts')} showSearch optionFilterProp="label" value={filters.asset_id} onChange={filter('asset_id')}
        options={[{ value: '', label: t('allHosts') }, ...props.hosts.map(h => ({ value: h.asset_id, label: h.hostname }))]} />
      <Select aria-label={t('severity')} value={filters.severity} options={choices(levels, 'allSeverities')} onChange={filter('severity')} />
      <Select aria-label={t('state')} value={filters.state} options={choices(states, 'allStates')} onChange={filter('state')} />
    </div>
    <small>{t('riskHint')}</small>
    {!read.data ? <Wait read={read} /> : <>
      {!read.data.items.length && <Empty description={t('noFindings')} />}
      <div>{read.data.items.map(row => <button key={row.finding_id} type="button" className="fleet-finding" onClick={() => select(row.finding_id)}>
        <Status value={row.severity} />
        <span><b>{t('rule_' + row.rule_id)}</b><small>{names.get(row.asset_id) ?? row.asset_id}
          {row.subject !== 'host' && ' · ' + row.subject}</small></span>
        <Status value={row.state} />
        <small>{formatChinaTime(row.observed_at)}
          {row.until && <small>{t('expires')} · {formatChinaTime(row.until)}</small>}</small>
        <ChevronRight size={17} />
      </button>)}</div>
      <Pages total={read.data.total} page={page} select={setPage} />
    </>}
    <Drawer open={!!id} title={t('evidenceTitle')} width={660} onClose={() => select('')} destroyOnHidden>
      {id && <FindingDetail key={id} {...props} id={id} select={select}
        onHost={key => { select(''); props.onHost(key); }} />}
    </Drawer>
  </>;
}
