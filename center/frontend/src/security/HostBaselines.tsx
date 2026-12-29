import { useEffect, useState } from 'react';
import { Alert, Button, Card, Checkbox, Descriptions, Input, Modal, Skeleton, Space, Table, Tag, Typography } from 'antd';
import { FileCheck2, Plus, Search } from 'lucide-react';
import { useLanguage } from '../i18n';
import { formatChinaTime } from '../time';

type Status = 'unassigned' | 'incomplete' | 'candidate' | 'matched' | 'drift' | 'stale';
type Host = {
  asset_id: string;
  version: number;
  status: Status;
  run_id: string | null;
  review_id: string | null;
  previous_version: number | null;
  approved_at: string | null;
  observed_at: string | null;
  changed_files: string[];
};
type Payload = { assets: Host[]; files: string[]; window_hours: number };
type Review = { host: Host; action: 'publish' | 'restore' };
type Props = {
  request: <T>(url: string, options?: RequestInit) => Promise<T>;
  assets: Array<{ asset_id: string; hostname: string }>;
  loading: boolean;
  canReview: boolean;
  onCreate: (assetId?: string) => void;
  onInspect: () => void;
};

const endpoint = '/api/security/baselines';
const statusColor = { candidate: 'blue', matched: 'green', drift: 'volcano', stale: 'gold', incomplete: 'gold', unassigned: 'default' };
const priority = { drift: 0, candidate: 1, stale: 2, incomplete: 3, unassigned: 4, matched: 5 };

export function HostBaselines({ request, assets, loading, canReview, onCreate, onInspect }: Props) {
  const { t } = useLanguage();
  const [data, setData] = useState<Payload>();
  const [failed, setFailed] = useState(false);
  const [notice, setNotice] = useState('');
  const [reload, setReload] = useState(0);
  const [query, setQuery] = useState('');
  const [review, setReview] = useState<Review>();
  const [confirmed, setConfirmed] = useState(false);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (loading) return;
    const controller = new AbortController();
    setData(undefined);
    setReview(undefined);
    setFailed(false);
    request<Payload>(endpoint, { signal: controller.signal, cache: 'no-store' })
      .then((payload) => {
        if (controller.signal.aborted) return;
        if (Array.isArray(payload?.assets) && Array.isArray(payload?.files)) setData(payload);
        else setFailed(true);
      })
      .catch(() => { if (!controller.signal.aborted) setFailed(true); });
    return () => controller.abort();
  }, [loading, reload, request]);

  const refresh = () => setReload((n) => n + 1);
  function openReview(host: Host, action: Review['action']) {
    setNotice('');
    setConfirmed(false);
    setReview({ host, action });
  }

  async function submit() {
    if (!review || !confirmed || !canReview || saving) return;
    const { host, action } = review;
    setSaving(true);
    try {
      await request(`${endpoint}/${encodeURIComponent(host.asset_id)}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action, expected_version: host.version, review_id: host.review_id }),
      });
      setNotice('baselineSaved');
    } catch (error) {
      const code = (error as { status?: number })?.status;
      setNotice(code === 409 ? 'baselineConflict' : code === 403 ? 'baselineForbidden' : 'baselineUnknown');
    } finally {
      setReview(undefined);
      setSaving(false);
      refresh();
    }
  }

  if (failed) return <Alert type="warning" showIcon message={t('baselineOffline')}
    action={<Button onClick={refresh}>{t('refresh')}</Button>} />;
  if (!data || loading) return <Card><Skeleton active /></Card>;
  const names = new Map(assets.map((asset) => [asset.asset_id, asset.hostname]));
  const term = query.trim().toLowerCase();
  const rows = data.assets.filter((host) => [host.asset_id, names.get(host.asset_id)]
    .some((name) => name?.toLowerCase().includes(term))).sort((a, b) => priority[a.status] - priority[b.status]);
  const restore = review?.action === 'restore';
  const title = t(restore ? 'baselineRestore' : 'baselinePublish');
  const host = review?.host;
  return <section className="security-center">
    {notice && <Alert showIcon closable type={notice === 'baselineSaved' ? 'success' : 'warning'}
      message={t(notice)} onClose={() => setNotice('')} />}
    <Card>
      <div className="security-head">
        <Typography.Title level={5}>{t('fileIntegrity')}</Typography.Title>
        <Space wrap>
          <Button onClick={onInspect}>{t('manageInspections')}</Button>
          <Button type="primary" icon={<Plus size={16} />} onClick={() => onCreate()}>{t('scheduleIntegrity')}</Button>
        </Space>
      </div>
      <p>{t('baselineIntro', { hours: data.window_hours })}</p>
      <Space wrap>{data.files.map((file) => <Tag key={file}>{file}</Tag>)}</Space>
      <p className="baseline-hint">{t(canReview ? 'baselineAdmin' : 'baselineOperator')}</p>
    </Card>
    <Card>
      <div className="security-head">
        <Typography.Title level={5}>{t('baselineOverview', {
          changed: data.assets.filter((row) => row.status === 'drift').length,
          pending: data.assets.filter((row) => row.status === 'candidate').length,
        })}</Typography.Title>
        <Input allowClear prefix={<Search size={15} />} value={query} placeholder={t('evidenceFilter')}
          aria-label={t('evidenceFilter')} onChange={(event) => setQuery(event.target.value)} />
      </div>
      <Table<Host> className="baseline-table" rowKey="asset_id" size="small" dataSource={rows}
        pagination={{ hideOnSinglePage: true }} scroll={{ x: 850 }} columns={[
          { title: t('evidenceAsset'), dataIndex: 'asset_id', width: 145, render: (id: string) =>
            <div className="coverage-asset">{names.get(id) || id}
              {names.get(id) && names.get(id) !== id && <Typography.Text type="secondary">{id}</Typography.Text>}
            </div> },
          { title: t('baselineState'), dataIndex: 'status', width: 145, render: (value: Status) =>
            <Tag color={statusColor[value]}>{t('baseline_' + value)}</Tag> },
          { title: t('baselineVersion'), width: 145, render: (_, row) => row.approved_at
            ? <div className="coverage-asset">v{row.version}<Typography.Text type="secondary">{formatChinaTime(row.approved_at)}</Typography.Text></div> : '—' },
          { title: t('baselineLatest'), width: 150, render: (_, row) => row.observed_at ? formatChinaTime(row.observed_at) : '—' },
          { title: t('coverageReason'), render: (_, row) => row.changed_files.length
            ? row.changed_files.map((file) => <div key={file}><code>{file}</code></div>) : t('baselineHelp_' + row.status) },
          {
            title: t('baselineDecision'), width: 170, render: (_: unknown, row: Host) => <Space direction="vertical" size={0}>
              {row.status === 'unassigned' &&
                <Button size="small" type="link" onClick={() => onCreate(row.asset_id)}>{t('scheduleIntegrity')}</Button>}
              {['incomplete', 'stale'].includes(row.status) &&
                <Button size="small" type="link" onClick={onInspect}>{t('manageInspections')}</Button>}
              {canReview && row.review_id && ['candidate', 'drift'].includes(row.status) &&
                <Button size="small" type="link" onClick={() => openReview(row, 'publish')}>{t('baselineReview')}</Button>}
              {canReview && row.review_id && row.previous_version &&
                <Button size="small" type="link" onClick={() => openReview(row, 'restore')}>{t('baselineRestore')}</Button>}
            </Space>,
          },
        ]} />
    </Card>
    <Modal title={<Space><FileCheck2 size={17} />{title}</Space>} open={Boolean(host) && canReview}
      okText={title} okButtonProps={{ disabled: !confirmed }} confirmLoading={saving}
      onOk={submit} onCancel={() => { if (!saving) setReview(undefined); }}>
      {host && <>
        <Descriptions column={1} size="small" className="baseline-review">
          <Descriptions.Item label={t('evidenceAsset')}>
            {names.get(host.asset_id) && names.get(host.asset_id) !== host.asset_id && `${names.get(host.asset_id)} · `}{host.asset_id}
          </Descriptions.Item>
          <Descriptions.Item label={t('baselineLatest')}>{formatChinaTime(host.observed_at)}</Descriptions.Item>
          <Descriptions.Item label={t('baselineEvidence')}>{host.run_id}</Descriptions.Item>
          <Descriptions.Item label={t('baselineVersion')}>{host.approved_at ? `v${host.version}` : '—'} → v{host.version + 1}</Descriptions.Item>
          <Descriptions.Item label={t('baselineFiles')}>{(restore || !host.changed_files.length ? data.files : host.changed_files).join(', ')}</Descriptions.Item>
        </Descriptions>
        <Alert showIcon type="warning" message={restore ? t('baselineRestoreNote', { version: host.previous_version }) : t('baselineConfirmNote')} />
        <Checkbox className="baseline-confirm" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)}>{t('baselineConfirm')}</Checkbox>
      </>}
    </Modal>
  </section>;
}
