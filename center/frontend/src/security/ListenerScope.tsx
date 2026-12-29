import { useEffect, useState } from 'react';
import { Alert, Button, Card, Input, Skeleton, Space, Table, Tag, Typography } from 'antd';
import { ArrowRight, Network, Plus, Search } from 'lucide-react';
import { useLanguage } from '../i18n';
import { formatChinaTime } from '../time';
import './security.css';

const order = ['wildcard_increase', 'changed', 'incomplete', 'interrupted', 'stale', 'initial', 'unassigned', 'unchanged'] as const;
type Status = typeof order[number];
type Counts = Record<'loopback' | 'wildcard' | 'specific', number>;
type Host = {
  asset_id: string;
  status: Status;
  current: Counts | null;
  previous: Counts | null;
  observed_at: string | null;
  previous_at: string | null;
};
type Data = { assets: Host[]; window_hours: number };
type Props = {
  request: <T>(url: string, options?: RequestInit) => Promise<T>;
  assets: { asset_id: string; hostname: string }[];
  loading: boolean;
  onCreate: (assetId?: string) => void;
  onInspect: () => void;
};

const changed = (row: Host) => row.status === 'wildcard_increase' || row.status === 'changed';
const missing = (row: Host) => ['incomplete', 'interrupted', 'stale'].includes(row.status);
const filters = { listenerAll: () => true, listenerChanged: changed, listenerMissing: missing };

export function ListenerScope({ request, assets, loading, onCreate, onInspect }: Props) {
  const { t } = useLanguage();
  const [data, setData] = useState<Data>();
  const [failed, setFailed] = useState(false);
  const [reload, setReload] = useState(0);
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<keyof typeof filters>('listenerAll');

  useEffect(() => {
    if (loading) return;
    const controller = new AbortController();
    setFailed(false);
    setData(undefined);
    request<Data>('/api/security/listeners', { signal: controller.signal, cache: 'no-store' })
      .then((value) => {
        if (controller.signal.aborted) return;
        if (Array.isArray(value?.assets)) setData(value);
        else setFailed(true);
      })
      .catch(() => { if (!controller.signal.aborted) setFailed(true); });
    return () => controller.abort();
  }, [request, loading, reload]);

  if (failed) return <Alert type="warning" message={t('listenerFailed')} showIcon
    action={<Button onClick={() => setReload((n) => n + 1)}>{t('refresh')}</Button>} />;
  if (!data || loading) return <Card><Skeleton active /></Card>;

  const names = new Map(assets.map((item) => [item.asset_id, item.hostname]));
  const term = query.trim().toLowerCase();
  const rows = data.assets.filter(filters[filter])
    .filter(({ asset_id }) => [asset_id, names.get(asset_id)].some((name) => name?.toLowerCase().includes(term)))
    .sort((a, b) => order.indexOf(a.status) - order.indexOf(b.status));
  function comparison(scope: keyof Counts, row: Host) {
    if (!row.current) return '—';
    const to = row.current[scope];
    if (!row.previous) return <strong>{to}</strong>;
    const from = row.previous[scope];
    return <span className="listener-change" aria-label={t('listenerDelta', { from, to })}>
      {from}<ArrowRight size={13} aria-hidden="true" />
      <strong className={from !== to ? 'listener-different' : ''}>{to}</strong>
    </span>;
  }

  return <section className="security-center">
    <Card>
      <div className="security-head">
        <Typography.Title level={5}>{t('listenerTitle')}</Typography.Title>
        <Space wrap>
          <Button onClick={onInspect}>{t('manageInspections')}</Button>
          <Button type="primary" icon={<Plus size={15} />} onClick={() => onCreate()}>{t('listenerAdd')}</Button>
        </Space>
      </div>
      <p>{t('listenerIntro', { hours: data.window_hours })}</p>
      <div className="listener-advice"><Network size={18} /><span>{t('listenerAdvice')}</span></div>
    </Card>
    <Card>
      <div className="security-head">
        <div className="coverage-filters">
          {(Object.keys(filters) as (keyof typeof filters)[]).map((key) =>
            <button type="button" key={key} aria-pressed={filter === key} onClick={() => setFilter(key)}>
              {t(key)}<strong>{data.assets.filter(filters[key]).length}</strong>
            </button>)}
        </div>
        <Input allowClear prefix={<Search size={15} />} value={query} placeholder={t('evidenceFilter')}
          aria-label={t('evidenceFilter')} onChange={(event) => setQuery(event.target.value)} />
      </div>
      <Table<Host> className="listener-table" rowKey="asset_id" size="small" dataSource={rows}
        pagination={{ hideOnSinglePage: true }} scroll={{ x: 920 }} columns={[
          { title: t('evidenceAsset'), dataIndex: 'asset_id', width: 153, render: (id: string) =>
            <div className="coverage-asset">{names.get(id) || id}
              {names.get(id) && names.get(id) !== id && <Typography.Text type="secondary">{id}</Typography.Text>}
            </div> },
          { title: t('listenerStatus'), width: 200, render: (_, row) =>
            <Tag color={changed(row) ? 'volcano' : missing(row) ? 'gold' : row.status === 'initial' ? 'blue' : 'default'}>
              {t('listener_' + row.status)}
            </Tag> },
          { title: t('listenerLoopback'), width: 112, render: (_, row) => comparison('loopback', row) },
          { title: t('listenerSpecific'), width: 136, render: (_, row) => comparison('specific', row) },
          { title: t('listenerWildcard'), width: 105, render: (_, row) => comparison('wildcard', row) },
          { title: t('listenerTimes'), render: (_, row) => {
            if (row.status === 'unassigned') return <Button type="link" size="small"
              onClick={() => onCreate(row.asset_id)}>{t('listenerAdd')}</Button>;
            if (!row.observed_at) return <Button type="link" size="small" onClick={onInspect}>{t('manageInspections')}</Button>;
            return <div className="coverage-asset">
              <span>{t('listenerNow')} · {formatChinaTime(row.observed_at)}</span>
              {row.previous_at && <Typography.Text type="secondary">
                {t('listenerBefore')} · {formatChinaTime(row.previous_at)}
              </Typography.Text>}
            </div>;
          } },
        ]} />
    </Card>
  </section>;
}
