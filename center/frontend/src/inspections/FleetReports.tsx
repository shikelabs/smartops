import { useState } from 'react';
import { Alert, Button } from 'antd';
import { Download, RefreshCw, Upload } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { formatChinaTime } from '../time';
import { Facts, Status, Switcher, type Access, type FleetReport, type UpdateInfo } from './FleetCore';

const distributions: Record<string, string> = {
  ubuntu: 'Ubuntu', debian: 'Debian', rhel: 'RHEL', rocky: 'Rocky Linux', almalinux: 'AlmaLinux',
};

export function Updates({ admin, request, data, onChange }: Access & { data: UpdateInfo; onChange: () => void }) {
  const { t } = useTranslation('inspection');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const apply = async (file?: File) => {
    if (file && (!file.size || file.size > 32 * 1024 * 1024 || !/\.json$/i.test(file.name))) {
      setError('sizeError');
      return;
    }
    setBusy(true);
    setError('');
    try {
      await request('/api/security/updates/' + (file ? 'import' : 'sync'), file ? {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: file,
      } : { method: 'POST' });
      onChange();
    } catch { setError(file ? 'rejected' : 'syncError'); }
    finally { setBusy(false); }
  };
  return <div className="fleet-stack">
    <div className="fleet-toolbar">
      <h4>{t('advisoryData')} <Status value={data.status} /></h4>
      {admin && <div className="fleet-actions">
        <label className="fleet-upload" aria-disabled={busy || !data.key_installed}>
          <Upload size={15} />{t('import')}
          <input type="file" accept="application/json,.json" aria-label={t('import')} disabled={busy || !data.key_installed}
            onChange={e => {
              const file = e.target.files?.[0];
              e.target.value = '';
              if (file) void apply(file);
            }} />
        </label>
        <Button icon={<RefreshCw size={14} />} disabled={!data.key_installed || !data.online} loading={busy}
          onClick={() => apply()}>{t('sync')}</Button>
      </div>}
    </div>
    {error && <Alert type="warning" showIcon message={t(error)} />}
    {!data.key_installed && <Alert type="warning" showIcon message={t('missingKey')} />}
    {!data.online && <small>{t('offline')}</small>}
    <small>{t('updatesHint')}</small>
    {data.version != null && <small>{data.kev ?
      t('kevCatalog', { version: data.kev.catalog_version, n: data.kev.count }) : t('kevMissing')}</small>}
    <Facts items={[[t('version'), data.version], [t('issued'), formatChinaTime(data.issued_at)],
      [t('installedAt'), formatChinaTime(data.installed_at)], [t('expires'), formatChinaTime(data.expires_at)]]} />
    <section>
      <h4>{t('support')}</h4>
      {data.catalogs.map(c => <div className="fleet-row" key={c.distro + c.release}>
        <strong>{t('releaseLine', { distro: distributions[c.distro] || c.distro, release: c.release })}</strong>
        <span>{t('support_end')} · {c.support_end || t('status_unknown')}</span>
      </div>)}
      {!data.catalogs.length && <p>{t('none')}</p>}
    </section>
    <small>{t('advisoryHint')}</small>
  </div>;
}

export function Reports({ data, setDays }: { data: FleetReport; setDays: (n: number) => void }) {
  const { t, i18n } = useTranslation('inspection');
  const columns = ['date', 'new', 'upgraded', 'resolved'] as const;
  const ruleColumns = ['new', 'upgraded', 'resolved', 'reviewed', 'false_positive', 'verification_failed'] as const;
  const headings = [t('reviewRule'), ...ruleColumns.map(k => t('review_' + k))];
  const rules = data.rule_review.map(row => [
    t('rule_' + row.rule_id), ...ruleColumns.map(k => row[k]),
  ]);
  const metrics = ['new', 'resolved', 'affected', 'highTotal', 'enrolled', 'complete'];
  const totals = [data.new, data.resolved, data.assets_affected, data.active_high, data.coverage.assigned, data.coverage.complete];
  const download = () => {
    // Only translated headings, dates and integer totals. Never export a row from an asset.
    const table = [metrics.map(k => t(k)), totals, [], columns.map(k => t(k)),
      ...data.trend.map(row => columns.map(k => row[k])), [], headings, ...rules];
    const csv = table.map(row => row.map(cell => '"' + String(cell).replace(/"/g, '""') + '"').join(',')).join('\r\n');
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob(['\ufeff', csv], { type: 'text/csv;charset=utf-8' }));
    link.download = ['WardFinch', data.as_of.slice(0, 10), data.days + 'd', i18n.language].join('-') + '.csv';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 3000);
  };
  const max = Math.max(1, ...data.trend.flatMap(x => [x.new, x.upgraded, x.resolved]));
  return <div className="fleet-stack">
    <div className="fleet-toolbar">
      <Switcher current={data.days === 7 ? 'week' : 'today'} select={k => setDays(k === 'week' ? 7 : 1)} items={['today', 'week']} />
      <Button onClick={download} icon={<Download size={15} />}>{t('export')}</Button>
    </div>
    <small>{t('reportHint')}</small>
    <Facts items={metrics.map((k, i) => [t(k), totals[i]])} />
    <div className="fleet-table-wrap">
      <table className="fleet-table"><thead><tr>{columns.map(k => <th key={k}>{t(k)}</th>)}</tr></thead>
        <tbody>{data.trend.map(row => <tr key={row.date}>
          <td>{row.date}</td>
          {(['new', 'upgraded', 'resolved'] as const).map(k => <td key={k}>
            <div className={'fleet-bar fleet-' + k}><i aria-hidden style={{ width: row[k] * 100 / max + '%' }} />
              <span>{row[k]}</span></div>
          </td>)}
        </tr>)}</tbody>
      </table>
    </div>
    <div className="fleet-columns">
      {([['severity', data.by_severity], ['state', data.by_state]] as const).map(([key, counts]) =>
        <article key={key} className="fleet-block">
          <b>{t(key)}</b>
          {Object.entries(counts).map(([id, n]) => <div key={id} className="fleet-row"><Status value={id} />{n}</div>)}
          {!Object.keys(counts).length && <small>{t('none')}</small>}
        </article>)}
    </div>
    {!!rules.length && <section>
      <h4>{t('reviewByRule')}</h4>
      <small>{t('reviewCounts')}</small>
      <div className="fleet-table-wrap">
        <table className="fleet-table">
          <thead><tr>{headings.map(k => <th key={k}>{k}</th>)}</tr></thead>
          <tbody>{rules.map((row, i) => <tr key={data.rule_review[i].rule_id}>
            {row.map((cell, j) => <td key={headings[j]}>{cell}</td>)}
          </tr>)}</tbody>
        </table>
      </div>
    </section>}
  </div>;
}
