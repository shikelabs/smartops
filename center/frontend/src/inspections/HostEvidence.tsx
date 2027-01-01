import { useState } from 'react';
import { Alert, Button, Empty, Input, Popconfirm } from 'antd';
import { RefreshCw } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { formatChinaTime } from '../time';
import {
  errorKey, Pages, pageSize, post, Status, Switcher, useRead, Wait, type Access, type Tier,
} from './FleetCore';
import { Evidence } from './FleetFindings';
import { ExternalReports } from './ExternalReports';

const dimensions = ['cpu', 'memory', 'swap', 'disk', 'inode', 'iowait'] as const;
type Metric = typeof dimensions[number];
type Sample = Record<Metric, number | null> & { observed_at: string };
type List<T> = { items: T[]; total: number; status: string };
type Component = { id: string; installed: string | null; running: string | null; state: string; active: boolean; sources?: string[] };
type Package = { name: string; manager: string; arch: string; source: string; source_version: string; version: string };
type Inventory = List<Package> & {
  observed_at: string | null; reboot_observed_at?: string | null; package_status?: string; platform: Record<string, unknown>; components: Component[];
  changes: { name: string; kind: string; arch: string; before: string[]; after: string[] }[];
  change_count?: number; changed_at?: string;
};
const scopes = ['all', 'affected', 'kev', 'review', 'unmatched'] as const;
type Scope = typeof scopes[number];
type Notice = {
  package: string; arch: string; state: string; version: string; severity: string | null; advisory_id: string | null;
  cves: string[]; kev_cves?: string[]; fix: string | null; source: string; compared_version: string | null;
};
type Notices = List<Notice> & {
  inventory_status?: string; uncovered: number; support: string; support_end?: string; version?: number;
  counts?: Record<Exclude<Scope, 'kev'>, number>;
  kev_count: number | null; lifecycle_count: number;
  lifecycle: { package: string; arch: string; version: string; support: string; support_end: string | null }[];
};
type Check = {
  check_id: string; run_id: string | null; status: string; observed_at: string | null;
  details: Record<string, unknown> & {
    files?: Record<string, { mode?: string; status: string }>;
    categories?: Record<string, { count: number; first: string; last: string }>;
    items?: Record<string, Record<string, unknown>>;
    gaps?: string[] | boolean; capped?: boolean;
  };
  baseline?: { status: string; version: number; review_id?: string; changes: string[]; can_restore: boolean };
};
type Inspection = { tiers: { tier: Tier; status: string; checks: Check[] }[] };
type HostProps = Access & { assetId: string };
type Panel = Access & { base: string; revision: number };

function Trend({ rows, metric }: { rows: Sample[]; metric: Metric }) {
  const { t } = useTranslation('inspection');
  const recent = rows[0][metric];
  const points = [...rows].reverse().map((r, index) => {
    const x = 3 + index * 294 / Math.max(1, rows.length - 1);
    return { at: Date.parse(r.observed_at), x, y: r[metric] == null ? null : 60 - r[metric] * 0.56 };
  });
  const path = points.map(({ at, x, y }, i) => {
    if (y == null) return '';
    const prev = points[i - 1];
    return (prev && prev.y != null && at - prev.at <= 600000 ? 'L' : 'M') + x + ' ' + y;
  }).join(' ');
  return <article className="fleet-trend">
    <small>{t(metric)}</small>
    <strong>{recent == null ? '—' : recent + '%'}</strong>
    {path.trim() ? <svg aria-hidden="true" viewBox="0 0 300 64" preserveAspectRatio="none">
      <path d="M0 4 H300 M0 32 H300 M0 60 H300" stroke="currentColor" strokeOpacity="0.15" fill="none" />
      <path d={path} stroke="currentColor" fill="none" strokeWidth="2" vectorEffect="non-scaling-stroke" />
      {points.map((p, i) => p.y != null && <circle key={i} cx={p.x} cy={p.y} r={i === points.length - 1 ? 3 : 1.5} fill="currentColor" />)}
    </svg> : <small>{t('sampleGap')}</small>}
  </article>;
}

function Metrics({ request, base, revision }: Panel) {
  const { t } = useTranslation('inspection');
  const read = useRead<List<Sample>>(request, base + '/metrics?limit=72', revision);
  if (!read.data) return <Wait read={read} />;
  const { items, status } = read.data;
  if (!items.length) return <Empty description={status === 'unassigned' ? t('disabledHost') : <Status value={status} />} />;
  return <>
    <div className="fleet-toolbar"><Status value={status} /><small>{formatChinaTime(items[items.length - 1].observed_at)} – {formatChinaTime(items[0].observed_at)}</small></div>
    <div className="fleet-metrics">{dimensions.map(k => <Trend key={k} metric={k} rows={items} />)}</div>
    <small>{t('sampleCount', { n: items.length, count: items.length })}</small>
    <small>{t('metricHint')}</small>
  </>;
}

function CheckView({ row, admin, request, base, refresh }: Panel & { row: Check; refresh: () => void }) {
  const { t } = useTranslation('inspection');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const { details, check_id: name, baseline } = row;
  const decide = async (action: 'publish' | 'restore') => {
    if (!baseline?.review_id) return;
    setBusy(true);
    try {
      await request(base + '/inspection/baselines/' + name,
        post({ action, expected_version: baseline.version, review_id: baseline.review_id }));
      refresh();
    } catch (err) { setError(errorKey(err)); }
    finally { setBusy(false); }
  };
  return <article className="fleet-block">
    <div className="fleet-toolbar"><b>{t('check_' + name)}</b><Status value={row.status} /></div>
    {row.observed_at && <small>{formatChinaTime(row.observed_at)} · <code>{row.run_id}</code></small>}
    <Evidence data={details} />
    {details.files && Object.entries(details.files).map(([key, item]) => <div className="fleet-row" key={key}>
      <span>{t('file_' + key)}</span><span>{item.mode} <Status value={item.status} /></span>
    </div>)}
    {details.items && Object.entries(details.items).filter(([, item]) => item.load !== 'not-found').map(([key, item]) =>
      <details key={key}><summary>{key} {item.state != null && <Status value={String(item.state)} />}
        {item.count != null && ' × ' + item.count}</summary><Evidence data={item} /></details>)}
    {details.categories && Object.entries(details.categories).map(([key, item]) =>
      <div className="fleet-row" key={key}><span>{t('rule_' + key)} × {item.count}</span>
        <small>{formatChinaTime(item.first)} – {formatChinaTime(item.last)}</small></div>)}
    {details.capped && <small>{t('capped')}</small>}
    {Array.isArray(details.gaps) && details.gaps.length > 0 &&
      <small>{t('unknownEvidence')} · {details.gaps.map(k => t(k, { defaultValue: k })).join(' · ')}</small>}
    {details.gaps === true && <small>{t('webGap')}</small>}
    {name.endsWith('_access') && <small>{t('webHint')}</small>}
    {name === 'ssh_policy' && <small>{t('sshHint')}</small>}
    {name === 'accounts' && <small>{t('authHint')}</small>}
    {details.categories && <small>{t('logsHint')}</small>}
    {baseline && row.observed_at && <div className="fleet-actions">
      <Status value={baseline.status} /><span>{t('baseline')} {baseline.version}</span>
      {baseline.changes.length > 0 && <small>{t('changes')} · {baseline.changes.map(k => t(k, { defaultValue: k })).join(' · ')}</small>}
      {admin && baseline.review_id && ['candidate', 'drift'].includes(baseline.status) &&
        <Popconfirm title={t('baselinePublish')} description={t('baselineHint')} okText={t('baselineConfirm')}
          cancelText={t('cancel')} onConfirm={() => decide('publish')}>
          <Button size="small" disabled={busy || !!error}>{t('baselinePublish')}</Button>
        </Popconfirm>}
      {admin && baseline.can_restore && <Popconfirm title={t('baselineRestore')} description={t('baselineRestoreHint')}
        okText={t('baselineConfirm')} cancelText={t('cancel')} onConfirm={() => decide('restore')}>
        <Button size="small" disabled={busy || !!error}>{t('baselineRestore')}</Button></Popconfirm>}
    </div>}
    {error && <Alert type="warning" showIcon message={t(error)} />}
  </article>;
}

function Checks(props: Panel) {
  const { t } = useTranslation('inspection');
  const read = useRead<Inspection>(props.request, props.base + '/inspection', props.revision);
  if (!read.data) return <Wait read={read} />;
  return <><small>{t('baselineInfo')}</small>
    {read.data.tiers.map(group => <section key={group.tier} className="fleet-stack">
      <div className="fleet-toolbar"><h4>{t('tier_' + group.tier)} · {t('cadence_' + group.tier)}</h4>
        <Status value={group.status} /></div>
      {group.status !== 'unassigned' && group.checks.map(row =>
        <CheckView key={row.check_id} {...props} row={row} refresh={read.reload} />)}
    </section>)}
  </>;
}


function Components({ items }: { items: Component[] }) {
  const { t } = useTranslation('inspection');
  const observed: Component[] = [];
  const missing: Component[] = [];
  for (const item of items) {
    if (item.active || item.installed || item.running || item.sources?.length) observed.push(item);
    else missing.push(item);
  }
  const name = (id: string) => t('component_' + id, { defaultValue: id });
  return <section>
    <h4>{t('components')}</h4>
    <small>{t('componentHint')}</small>
    {observed.map(item => <div className="fleet-component" key={item.id}>
      <b>{name(item.id)}</b>
      <span><small>{t('installed')}</small><span>{item.installed || '—'}</span></span>
      <span><small>{t(item.sources?.includes('declaration') ? 'declaredVersion' : 'running')}</small>
        <span>{item.running || (item.active ? t('status_unverified') : '—')}</span></span>
      <Status value={item.state} />
    </div>)}
    {missing.length > 0 && <details className="fleet-unobserved">
      <summary>{t('noComponentEvidence', { n: missing.length, count: missing.length })}</summary>
      <small>{t('missingComponentHint')}</small>
      <ul>{missing.map(item => <li key={item.id}>{name(item.id)}</li>)}</ul>
    </details>}
  </section>;
}

function Software({ base, request, revision }: Panel) {
  const { t } = useTranslation('inspection');
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const qs = new URLSearchParams({ q: search, limit: String(pageSize), offset: String((page - 1) * pageSize) });
  const read = useRead<Inventory>(request, base + '/software?' + qs, revision);
  const data = read.data;
  return <>
    <Input.Search allowClear enterButton maxLength={192} placeholder={t('findPackage')}
      onSearch={q => { setPage(1); setSearch(q.trim()); }} />
    {!data ? <Wait read={read} /> : <>
      <div className="fleet-toolbar"><Status value={data.status} /><small>{t('since')} · {formatChinaTime(data.observed_at)}</small></div>
      {data.status === 'unassigned' ? <p>{t('disabledHost')}</p> : <>
        <Evidence data={data.reboot_observed_at ? { ...data.platform, reboot_observed_at: data.reboot_observed_at } : data.platform} />
        {!search && data.components.length > 0 && <Components items={data.components} />}
        {!search && data.changes.length > 0 && <details className="fleet-block">
          <summary>{t('packageChanges')} · {t('changeCount', { n: data.change_count ?? data.changes.length, count: data.change_count ?? data.changes.length })}</summary>
          <small>{formatChinaTime(data.changed_at)}</small>
          {data.changes.map(row => <div className="fleet-row" key={row.name + ':' + row.arch}>
            <span>{row.name} · {row.arch}<small>{row.before.join(', ') || '—'} → {row.after.join(', ') || '—'}</small></span>
            <Status value={row.kind} /></div>)}
        </details>}
        <section><h4>{t('packageList')} · {t('countPackages', { n: data.total, count: data.total })}{' '}
          {data.package_status && <Status value={data.package_status} />}</h4>
          {!data.items.length && <Empty description={t('none')} />}
          {data.items.map(p => <div className="fleet-row" key={[p.name, p.version, p.arch].join(':')}>
            <span><b>{p.name}</b><small>{p.manager} · {p.arch}</small></span>
            <span>{p.version}<small>{t('source')} · {p.source} {p.source_version}</small></span>
          </div>)}
          <Pages total={data.total} page={page} select={setPage} />
        </section>
      </>}
    </>}
  </>;
}

function Advisories({ base, request, revision }: Panel) {
  const { t } = useTranslation('inspection');
  const [page, setPage] = useState(1);
  const [scope, setScope] = useState<Scope>('all');
  const [query, setQuery] = useState('');
  const params = new URLSearchParams({ scope, q: query, limit: String(pageSize), offset: String((page - 1) * pageSize) });
  const read = useRead<Notices>(request, base + '/advisories?' + params, revision);
  const data = read.data;
  const counts = data?.counts;
  return <>
    <Input.Search allowClear enterButton maxLength={192} aria-label={t('findNotice')} placeholder={t('findNotice')}
      onSearch={q => { setPage(1); setQuery(q.trim()); }} />
    {!data ? <Wait read={read} /> : <>
      <div className="fleet-toolbar"><span>{t('advisoryData')} <Status value={data.status} /></span>
        {data.version && <small>v{data.version}</small>}</div>
      <div>{t('support')} <Status value={data.support} /> {data.support_end}</div>
      {data.lifecycle?.length > 0 && <details className="fleet-block">
        <summary>{t('lifecycleRows', { n: data.lifecycle.length, total: data.lifecycle_count })}</summary>
        <small>{t('lifecycleHint')}</small>
        {data.lifecycle.map(item => <div className="fleet-row" key={[item.package, item.version, item.arch].join(':')}>
          <span><b>{item.package}</b><small>{item.version} · {item.arch}</small></span>
          <span><Status value={item.support} />{item.support_end}</span>
        </div>)}
      </details>}
      {data.status === 'current' && data.kev_count == null && <small>{t('kevMissing')}</small>}
      <small>{t('advisoryNotice')}</small>
      {data.status === 'current' && data.inventory_status === 'incomplete' &&
        <Alert type="info" showIcon message={t('partialSoftware')} />}
      {data.uncovered > 0 && <Alert type="warning" showIcon message={t('uncovered', { n: data.uncovered, count: data.uncovered })} />}
      {counts && <div className="fleet-switch fleet-notice-scopes" role="group" aria-label={t('noticeFilters')}>
        {scopes.map(key => (key !== 'kev' || data.kev_count != null) &&
          <button key={key} type="button" aria-pressed={scope === key}
            onClick={() => { setScope(key); setPage(1); }}>
            {t('notices_' + key, { n: key === 'kev' ? data.kev_count : counts[key] })}
          </button>)}
      </div>}
      {!data.items.length && <Empty description={t(counts && (scope !== 'all' || query) ? 'noFilteredNotices' : 'noAdvisories')} />}
      {data.items.map(row => row.advisory_id === null ?
        <div key={[row.package, row.arch, row.version].join(':')} className="fleet-row">
          <span><b>{row.package}</b><small>{t('source')} · {row.source}</small></span>
          <span>{row.version}<small>{row.arch}</small></span>
        </div> :
        <article key={[row.package, row.arch, row.version, row.advisory_id].join(':')} className="fleet-block">
          <div className="fleet-toolbar"><b>{row.advisory_id}</b>
            <span>{row.severity && <Status value={row.severity} />}<Status value={row.state} /></span>
          </div>
          {!!row.cves.length && <p>{row.cves.join(', ')}</p>}
          {!!row.kev_cves?.length && <Alert type="warning" showIcon
            message={t('kev_cves') + ' · ' + row.kev_cves.join(', ')} description={t('kevHint')} />}
          <Evidence data={{ package: row.package, version: row.version, arch: row.arch, source: row.source,
            compared_version: row.compared_version, fix: row.fix }} />
        </article>)}
      <Pages total={data.total} page={page} select={setPage} />
    </>}
  </>;
}

const views = { metrics: Metrics, checks: Checks, software: Software, advisories: Advisories, external: ExternalReports };

export function HostEvidence({ assetId, ...access }: HostProps) {
  const { t } = useTranslation('inspection');
  const [mode, setMode] = useState('metrics');
  const [revision, setRevision] = useState(0);
  const View = views[mode as keyof typeof views];
  return <div className="fleet-stack">
    <div className="fleet-toolbar fleet-host-toolbar">
      <Switcher items={Object.keys(views)} current={mode} select={setMode} />
      <Button type="text" icon={<RefreshCw size={16} />} aria-label={t('refresh')} onClick={() => setRevision(x => x + 1)} />
    </div>
    <View {...access} key={assetId} base={'/api/assets/' + encodeURIComponent(assetId)} revision={revision} />
  </div>;
}
