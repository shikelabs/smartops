import { useState } from 'react';
import { Alert, Modal } from 'antd';
import { Upload } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { formatChinaTime } from '../time';
import { Facts, Status, useRead, Wait, type Access } from './FleetCore';

type Format = 'cyclonedx' | 'ecs' | 'sarif';
type Summary = Record<string, number | null | string[] | Record<string, number>>;
type Entry = {
  format: Format; tier: string; revision: string | null;
  report: { status: string; imported_at: string; observed_at: string | null; summary: Summary } | null;
};
const names = { cyclonedx: 'CycloneDX', ecs: 'ECS', sarif: 'SARIF' };
const fields = {
  cyclonedx: ['components', 'versioned', 'unknown_version', 'unclassified', 'cve_count', 'excluded', 'unlinked'],
  ecs: ['events', 'alerts', 'unclassified', 'max_risk'],
  sarif: ['results', 'suppressed'],
};

function SummaryCard({ format, report }: Entry) {
  const { t } = useTranslation('inspection');
  if (!report) return null;
  const { summary, observed_at, imported_at } = report;
  return <>
    <small>{t('externalObserved')} · {observed_at ? formatChinaTime(observed_at) : t('status_unknown')}
      <br />{t('externalImported')} · {formatChinaTime(imported_at)}</small>
    <Facts items={fields[format].map(key => [t('external_' + key), summary[key] == null ? '—' : String(summary[key])])} />
    {['ecosystems', 'categories', 'levels', 'checks'].map(key => {
      const group = summary[key];
      return group && typeof group === 'object' && !Array.isArray(group) && Object.keys(group).length ?
        <section key={key}>
          <b>{t('external_' + key)}</b>
          {Object.entries(group).map(([label, count]) => <div key={label} className="fleet-row">
            <span>{key === 'ecosystems' ? label : t('external_' + label)}</span><b>{count}</b>
          </div>)}
        </section> : null;
    })}
    {Array.isArray(summary.cves) && summary.cves.length > 0 && <details>
      <summary>{t('externalCves')}</summary>
      {summary.cves.map(cve => <p key={cve}>{cve}</p>)}
    </details>}
  </>;
}

export function ExternalReports({ request, admin, base, revision }: Access & { base: string; revision: number }) {
  const { t } = useTranslation('inspection');
  const path = base + '/inspection/reports';
  const read = useRead<{ items: Entry[] }>(request, path, revision);
  const [chosen, setChosen] = useState<{ file: File; entry: Entry }>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const choose = (file: File | undefined, entry: Entry) => {
    if (!file) return;
    setError('');
    const valid = entry.format === 'ecs' ? /\.(ndjson|jsonl|json)$/i : /\.(json|sarif)$/i;
    if (!file.size || file.size > 4 * 1024 * 1024 || !valid.test(file.name)) setError('externalFileError');
    else setChosen({ file, entry });
  };
  async function submit() {
    if (!chosen || busy) return;
    const { entry, file } = chosen;
    setBusy(true);
    try {
      await request(path + '/' + entry.format, {
        method: 'POST', headers: { 'Content-Type': 'application/json', 'If-Match': '"' + entry.revision + '"' },
        body: file,
      });
      read.reload();
    } catch (err) {
      const changed = (err as { status?: number })?.status === 409;
      setError(changed ? 'externalChanged' : 'externalRejected');
      if (changed) read.reload();
    } finally {
      setBusy(false);
      setChosen(undefined);
    }
  }
  if (!read.data) return <Wait read={read} />;
  return <div className="fleet-stack">
    <Alert type="info" showIcon message={t('externalNote')} />
    {error && <Alert type="warning" showIcon message={t(error)} />}
    {read.data.items.map(entry => {
      const name = names[entry.format];
      const title = t('externalImport', { name });
      return <article key={name} className="fleet-block">
        <div className="fleet-toolbar">
          <b>{name} {entry.report && <Status value={entry.report.status} />}</b>
          {admin && <label className="fleet-upload" aria-disabled={busy || !entry.revision}>
            <Upload size={15} />{title}
            <input type="file" aria-label={title} disabled={busy || !entry.revision}
              accept={entry.format === 'ecs' ? '.jsonl,.ndjson,.json' : '.json,.sarif'}
              onChange={e => { choose(e.target.files?.[0], entry); e.target.value = ''; }} />
          </label>}
        </div>
        <small>{t('external_' + entry.format)}</small>
        {!entry.revision && <p>{t('externalRequired', { tier: t('tier_' + entry.tier) })}</p>}
        <SummaryCard {...entry} />
      </article>;
    })}
    <Modal open={!!chosen} title={chosen && t('externalImport', { name: names[chosen.entry.format] })}
      okText={t('externalConfirm')} cancelText={t('cancel')} confirmLoading={busy} onOk={submit}
      closable={!busy} maskClosable={!busy} onCancel={() => { if (!busy) setChosen(undefined); }}>
      <p>{t('externalConfirmHint')}</p>
    </Modal>
  </div>;
}
