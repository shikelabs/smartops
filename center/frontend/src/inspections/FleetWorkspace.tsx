import { useState } from 'react';
import { Alert, Button, Drawer, Empty, Input } from 'antd';
import { ChevronRight, Plus, RefreshCw, Server } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { AssetRow } from '../assets/AssetManagement';
import {
  Pages, pageSize, Status, Switcher, tiers, webTiers, useRead, Wait,
  type Access, type Coverage, type FleetReport, type Host, type Profile, type UpdateInfo,
} from './FleetCore';
import { ProfileEditor, Profiles } from './FleetProfiles';
import { Findings } from './FleetFindings';
import { Reports, Updates } from './FleetReports';
import { HostEvidence } from './HostEvidence';

function Hosts({ hosts, coverage, select }: { hosts: Host[]; coverage: Coverage; select: (key: string) => void }) {
  const { t } = useTranslation('inspection');
  const [page, setPage] = useState(1);
  const [filter, setFilter] = useState('');
  const status = new Map(coverage.assets.map(a => [a.asset_id, a]));
  const shown = hosts.filter(h => [h.hostname, ...(h.tags ?? [])].join(' ').toLowerCase().includes(filter.toLowerCase()));
  return <>
    <Input allowClear placeholder={t('findHost')} value={filter} onChange={e => { setFilter(e.target.value); setPage(1); }} />
    <small>{t('coverageHint')}</small>
    <div>{shown.slice((page - 1) * pageSize, page * pageSize).map(host =>
      <button type="button" key={host.asset_id} className="fleet-host" onClick={() => select(host.asset_id)}>
        <span><Server size={16} /> <b>{host.hostname}</b><small>{host.node_path}</small>
          {webTiers.map(tier => {
            const state = status.get(host.asset_id)?.tiers[tier];
            return state && state !== 'unassigned' && <small key={tier}>{t('tier_' + tier)} <Status value={state} /></small>;
          })}
        </span>
        {tiers.map(tier => <span key={tier}><small>{t('tier_' + tier)}</small>
          <Status value={status.get(host.asset_id)?.tiers[tier] ?? 'unassigned'} /></span>)}
        <ChevronRight size={17} />
      </button>)}</div>
    {!shown.length && <Empty description={t(hosts.length ? 'none' : 'noHosts')} />}
    <Pages total={shown.length} page={page} select={setPage} />
  </>;
}

type Props = Access & { assets: AssetRow[]; loading: boolean; onRefresh: () => Promise<void> };

export function FleetWorkspace({ request, admin, assets, loading, onRefresh }: Props) {
  const { t } = useTranslation('inspection');
  const [view, setView] = useState('risks');
  const [editing, setEditing] = useState(false);
  const [host, setHost] = useState('');
  const [days, setDays] = useState(1);
  const [notice, setNotice] = useState('');
  const [version, setVersion] = useState(0);
  const revision = 2 * version + Number(loading);
  const report = useRead<FleetReport>(request, !loading ? '/api/security/inspection-report?days=' + days : null, revision);
  const updates = useRead<UpdateInfo>(request, !loading ? '/api/security/updates' : null, revision);
  const coverage = useRead<{ inspections: Coverage }>(request,
    view === 'hosts' && !loading ? '/api/security/coverage' : null, revision);
  const profiles = useRead<{ items: Profile[] }>(request,
    (view === 'profiles' || editing) && !loading ? '/api/inspection/profiles' : null, revision);
  const hosts = assets.filter(a => a.asset_type === 'host_linux');
  const open = hosts.find(a => a.asset_id === host);
  const profileList = profiles.data?.items;
  const props = { hosts, admin, request };
  const refresh = (message = '') => { setNotice(message); setVersion(v => v + 1); };
  const select = (key: string) => { setView(key); setNotice(''); };
  const counts = report.data?.coverage;
  const metrics = [
    ['enrolled', counts ? counts.assigned + ' / ' + counts.applicable : '—', 'hosts'],
    ['complete', counts?.complete ?? '—', 'hosts'],
    ['highTotal', report.data?.active_high ?? '—', 'risks'],
    ['advisoryData', updates.data?.status ? t('status_' + updates.data.status) : '—', 'updates'],
  ] as const;
  return <section className="fleet-workspace fleet-stack">
    <div className="fleet-toolbar">
      <div><h2>{t('title')}</h2><small>{t('purpose')}</small></div>
      <div className="fleet-actions">
        <Button icon={<RefreshCw size={14} />} aria-label={t('refresh')} disabled={loading} onClick={() => refresh()} />
        {admin && <Button type="primary" icon={<Plus size={16} />} disabled={!hosts.length || loading}
          onClick={() => { select('profiles'); setEditing(true); }}>{t('newProfile')}</Button>}
      </div>
    </div>
    {!hosts.length && !loading && <Alert showIcon type="info" message={t('noHosts')} />}
    <div className="fleet-cards">
      {metrics.map(([key, value, dest]) => <button type="button" key={key} onClick={() => select(dest)}
        className={key === 'highTotal' && Number(value) > 0 ? 'attention' : ''}>
        <small>{t(key)}<ChevronRight size={15} /></small><strong>{value}</strong>
      </button>)}
    </div>
    <div className="fleet-surface fleet-stack">
      <Switcher items={['risks', 'hosts', 'profiles', 'updates', 'reports']} current={view} select={select} />
      {notice && <Alert type="success" showIcon message={t(notice)} closable onClose={() => setNotice('')} />}
      {(report.error || updates.error) && view !== 'reports' && view !== 'updates' &&
        <Alert message={t('noEvidence')} showIcon type="warning" />}
      {view === 'risks' && !loading && <Findings {...props} revision={revision} onChange={() => refresh('decisionSaved')} onHost={setHost} />}
      {view === 'hosts' && (coverage.data?.inspections ?
        <Hosts hosts={hosts} coverage={coverage.data.inspections} select={setHost} /> :
        <Wait read={{ ...coverage, error: coverage.error || !!coverage.data }} />)}
      {view === 'profiles' && (profileList ? <Profiles {...props} profiles={profileList}
        onChange={() => { refresh('disabled'); void onRefresh(); }} /> : <Wait read={profiles} />)}
      {view === 'updates' && (updates.data?.status ? <Updates {...props} data={updates.data} onChange={() => refresh('updated')} /> :
        <Wait read={{ ...updates, error: updates.error || !!updates.data }} />)}
      {view === 'reports' && (report.data?.coverage ? <Reports data={report.data} setDays={setDays} /> :
        <Wait read={{ ...report, error: report.error || !!report.data }} />)}
    </div>
    {editing && profileList && <ProfileEditor {...props} profiles={profileList} onClose={() => setEditing(false)}
      onChange={() => { refresh('enabled'); void onRefresh(); }} />}
    <Drawer open={!!open} title={open?.hostname} width={780} destroyOnHidden onClose={() => setHost('')}>
      {open && <HostEvidence admin={admin} assetId={open.asset_id} request={request} />}
    </Drawer>
  </section>;
}
