import { useState } from 'react';
import { Alert, Button, Checkbox, Drawer, Input, InputNumber, Popconfirm, Select } from 'antd';
import { Clock3, Play } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { formatChinaTime } from '../time';
import { errorKey, inspectionTiers, post, tiers, type Access, type Host, type Profile, type Tier } from './FleetCore';

type Props = Access & { hosts: Host[]; profiles: Profile[]; onChange: () => void };
const thresholds = { cpu: 90, memory: 90, swap: 90, inode: 90, iowait: 30 };
type Preview = {
  preview_id: string; expires_at: string; asset_count: number;
  tiers: { tier: Tier; reads_per_run: number; requires: string[]; checks: string[] }[];
};

export function ProfileEditor({ hosts, profiles, request, onClose, onChange }: Props & { onClose: () => void }) {
  const { t } = useTranslation('inspection');
  const [enabled, setEnabled] = useState<Tier[]>([...tiers]);
  const [targets, setTargets] = useState<string[]>([]);
  const [group, setGroup] = useState('');
  const [search, setSearch] = useState('');
  const [values, setValues] = useState(thresholds);
  const [preview, setPreview] = useState<Preview>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const groups = Array.from(new Set(hosts.map(h => h.node_path).filter((v): v is string => !!v))).sort();
  const unavailable = (selected: Tier[]) => new Set(profiles.filter(p => p.enabled && p.tiers.some(tier => selected.includes(tier)))
    .flatMap(p => p.asset_ids));
  const blocked = unavailable(enabled);
  const shown = hosts.filter(h => (!group || h.node_path === group) &&
    [h.hostname, ...(h.tags ?? [])].join(' ').toLowerCase().includes(search.trim().toLowerCase()));
  const available = shown.filter(h => !blocked.has(h.asset_id));
  const names = new Map(hosts.map(h => [h.asset_id, h.hostname]));
  const payload = { asset_ids: targets, tiers: enabled,
    ...Object.fromEntries(Object.entries(values).map(([k, v]) => [k + '_percent', v])) };
  const actionLabel = t(preview ? 'enable' : 'preview');
  const apply = async () => {
    setBusy(true);
    setError('');
    try {
      if (preview) {
        await request('/api/inspection/profiles', post({ ...payload, preview_id: preview.preview_id }));
        onChange();
        onClose();
      } else {
        setPreview(await request<Preview>('/api/inspection/profiles/preview', post(payload)));
      }
    } catch (err) {
      setError(errorKey(err));
      setPreview(undefined);
    } finally { setBusy(false); }
  };

  return <Drawer open width={660} title={t(preview ? 'previewTitle' : 'newProfile')} onClose={onClose}
    closable={!busy} maskClosable={!busy} keyboard={!busy}
    footer={<div className="fleet-toolbar">
      <Button disabled={busy} onClick={preview ? () => setPreview(undefined) : onClose}>{t(preview ? 'back' : 'cancel')}</Button>
      <Button key={preview ? 'enable' : 'preview'} type="primary" aria-label={actionLabel} aria-busy={busy}
        disabled={busy || !enabled.length || !targets.length || targets.length > 500}
        loading={busy} onClick={apply}>{actionLabel}</Button>
    </div>}>
    <div className="fleet-stack">
      {error && <Alert type="warning" showIcon message={t(error)} />}
      <Alert type="info" showIcon message={t('readScope')} />
      {preview ? <>
        <div className="fleet-toolbar"><strong>{t('countHosts', { n: preview.asset_count, count: preview.asset_count })}</strong>
          <span>{t('expires')} · {formatChinaTime(preview.expires_at)}</span></div>
        <div className="fleet-targets">{targets.map(id => names.get(id) ?? id).join(' · ')}</div>
        {preview.tiers.map(item => <article key={item.tier} className="fleet-block">
          <div className="fleet-toolbar"><strong>{t('tier_' + item.tier)} · {t('cadence_' + item.tier)}</strong>
            <span>{t('reads', { n: item.reads_per_run })}</span></div>
          <p>{item.checks.map(id => t('check_' + id)).join(' · ')}</p>
          <small>{t('requirements')} · {item.requires.map(x => t('req_' + x)).join(' / ')}</small>
          {item.tier === 'fast' && <p>{Object.entries(values).map(([k, v]) => t(k) + ' ' + v + '%').join(' · ')}</p>}
        </article>)}
        <small>{t('schedule')}</small>
      </> : <fieldset className="fleet-stack" disabled={busy}>
        <strong>{t('tierSelection')}</strong>
        <div className="fleet-options">{inspectionTiers.map(tier => <Checkbox disabled={busy} key={tier}
          checked={enabled.includes(tier)} onChange={e => {
            const next = inspectionTiers.filter(x => x === tier ? e.target.checked : enabled.includes(x));
            setEnabled(next);
            const skip = unavailable(next);
            setTargets(targets.filter(key => !skip.has(key)));
          }}>{t('tier_' + tier)} · {t('cadence_' + tier)}</Checkbox>)}</div>
        <small>{t('webHint')}</small>
        <div className="fleet-toolbar"><strong>{t('includeHosts')}</strong><span>{t('selection', { n: targets.length })}</span></div>
        <div className="fleet-controls">
          {groups.length > 0 && <Select value={group} aria-label={t('chooseGroup')} onChange={setGroup}
            options={['', ...groups].map(g => ({ value: g, label: g || t('chooseGroup') }))} />}
          <Input allowClear placeholder={t('findHost')} value={search} onChange={e => setSearch(e.target.value)} />
        </div>
        <div className="fleet-toolbar">
          <Button size="small" disabled={busy || !available.length} onClick={() =>
            setTargets(Array.from(new Set([...targets, ...available.map(h => h.asset_id)])).slice(0, 500))
          }>{t('selectAvailable')}</Button>
          <Button size="small" type="text" onClick={() => setTargets([])}>{t('clear')}</Button>
        </div>
        {!available.length && <small>{t('noAvailable')}</small>}
        <div className="fleet-host-picker">{shown.map(h => {
          const id = h.asset_id;
          return <Checkbox key={id} checked={targets.includes(id)}
            disabled={busy || blocked.has(id) || (!targets.includes(id) && targets.length >= 500)}
            onChange={e => setTargets(e.target.checked ? [...targets, id] : targets.filter(x => x !== id))}>
            {h.hostname} {blocked.has(id) && <small>· {t('overlap')}</small>}
          </Checkbox>;
        })}</div>
        {enabled.includes('fast') && <>
          <strong>{t('thresholds')}</strong>
          <div className="fleet-thresholds">
            {Object.entries(values).map(([k, v]) => <label key={k}>{t(k)}
              <InputNumber min={1} max={100} precision={0} value={v} suffix="%" disabled={busy}
                onChange={n => setValues(old => ({ ...old, [k]: n ?? thresholds[k as keyof typeof thresholds] }))} />
            </label>)}
          </div>
          <small>{t('sustained')}</small>
        </>}
      </fieldset>}
    </div>
  </Drawer>;
}

export function Profiles({ profiles, hosts, admin, request, onChange }: Props) {
  const { t } = useTranslation('inspection');
  const [busy, setBusy] = useState('');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const run = async (url: string, success: string) => {
    setBusy(url);
    setNotice('');
    setError('');
    try {
      await request(url, post({}));
      setNotice(success);
      if (success === 'disabled') onChange();
    } catch (err) { setError(success === 'queued' ? 'runFailed' : errorKey(err)); }
    finally { setBusy(''); }
  };
  const names = new Map(hosts.map(h => [h.asset_id, h.hostname]));
  return <div className="fleet-stack">
    <small>{t('profileInfo')}</small>
    {error && <Alert showIcon type="warning" message={t(error)} />}
    {notice && <Alert type="success" showIcon message={t(notice)} />}
    {profiles.length === 0 && <p>{t('none')}</p>}
    {profiles.map(p => <div className="fleet-block" key={p.profile_id}>
      <div className="fleet-toolbar"><strong>{t('profileLabel', { id: p.profile_id.slice(0, 8) })} · {t('countHosts', { n: p.asset_ids.length, count: p.asset_ids.length })}</strong>
        {p.enabled && admin ? <Popconfirm title={t('disableQuestion')} okText={t('disable')} cancelText={t('cancel')}
          onConfirm={() => run('/api/inspection/profiles/' + p.profile_id + '/disable', 'disabled')}>
          <Button danger size="small" disabled={!!busy}>{t('disable')}</Button></Popconfirm> :
          !p.enabled ? <small>{t('disabled')}</small> : null}
      </div>
      <div className="fleet-targets">{p.asset_ids.map(id => names.get(id) ?? id).join(' · ')}</div>
      {p.tiers.map(tier => <div className="fleet-row" key={tier}>
        <span><Clock3 size={14} /> {t('tier_' + tier)} · {t('cadence_' + tier)}</span>
        {p.enabled && admin && <Button className="fleet-run" size="small" disabled={!!busy} icon={<Play size={12} />}
          onClick={() => run('/api/collection/jobs/' + p.jobs[tier] + '/run', 'queued')}>{t('run')}</Button>}
      </div>)}
    </div>)}
  </div>;
}
