import { useEffect, useState, type ReactNode } from 'react';
import { Alert, Button, Pagination, Skeleton, Tag } from 'antd';
import { useTranslation } from 'react-i18next';
import type { AssetRow } from '../assets/AssetManagement';
import './fleet.css';

export type Request = <T>(path: string, options?: RequestInit) => Promise<T>;
export type Access = { request: Request; admin: boolean };
export type Host = Pick<AssetRow, 'asset_id' | 'hostname' | 'node_path' | 'tags'>;
export const tiers = ['fast', 'security', 'software', 'daily'] as const;
export const webTiers = ['nginx', 'caddy', 'apache'] as const;
export const inspectionTiers = [...tiers, ...webTiers] as const;
export type Tier = typeof inspectionTiers[number];
export type Profile = {
  profile_id: string; enabled: boolean; asset_ids: string[]; jobs: Partial<Record<Tier, string>>; tiers: Tier[];
};
export type Coverage = {
  assigned: number; applicable: number; complete: number;
  assets: { asset_id: string; status: string; tiers: Record<Tier, string> }[];
};
export type UpdateInfo = {
  kev?: { catalog_version: string; count: number; released_at: number } | null;
  version: number | null; online: boolean; status: string; key_installed: boolean; expires_at?: string;
  issued_at?: string; installed_at?: string; catalogs: { distro: string; release: string; support_end: string | null }[];
};
export type FleetReport = {
  days: number; as_of: string; start: string; coverage: Coverage; new: number; resolved: number;
  active_high: number; assets_affected: number; by_state: Record<string, number>; by_severity: Record<string, number>;
  trend: { date: string; new: number; resolved: number; upgraded: number }[];
  rule_review: { rule_id: string; new: number; resolved: number; upgraded: number; reviewed: number;
    false_positive: number; verification_failed: number }[];
};
export const pageSize = 20;

export const post = (payload: unknown): RequestInit => ({
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
});

export const errorKey = (error: unknown) => (error as { status?: number })?.status === 409 ? 'conflict' : 'saveError';

export function useRead<T>(request: Request, path: string | null, revision = 0) {
  const [reload, setReload] = useState(0);
  const [record, setRecord] = useState<{ key: string; data?: T; error?: boolean }>();
  const key = [revision, reload, path].join('/');
  useEffect(() => {
    if (!path) return;
    const control = new AbortController();
    request<T>(path, { cache: 'no-store', signal: control.signal })
      .then(data => { if (!control.signal.aborted) setRecord({ key, data }); })
      .catch(() => { if (!control.signal.aborted) setRecord({ key, error: true }); });
    return () => control.abort();
  }, [request, path, key]);
  const current = path && key === record?.key ? record : undefined;
  return { data: current?.data, error: !!current?.error, reload: () => setReload(v => v + 1) };
}

export function Wait({ read }: { read: { error: boolean; reload: () => void } }) {
  const { t } = useTranslation('inspection');
  return read.error ? <Alert type="warning" showIcon message={t('loadError')}
    action={<Button size="small" onClick={read.reload}>{t('tryAgain')}</Button>} /> :
    <div aria-label={t('loading')} aria-busy><Skeleton active title={false} paragraph={{ rows: 3 }} /></div>;
}

export function Status({ value }: { value: string }) {
  const { t } = useTranslation('inspection');
  const tone = ['high', 'critical', 'failed', 'drift', 'affected', 'fix_available', 'invalid'].includes(value)
    ? 'red' : ['ok', 'current', 'in_support', 'match', 'fixed', 'active', 'resolved', 'continuous'].includes(value)
    ? 'green' : ['incomplete', 'medium', 'open', 'stale', 'expired', 'mismatch', 'denied', 'required',
      'interrupted', 'candidate', 'review', 'gap', 'ambiguous', 'rotated', 'truncated'].includes(value)
    ? 'gold' : ['confirmed', 'approved', 'verifying', 'maintenance', 'planned', 'remediating'].includes(value)
    ? 'blue' : 'default';
  return <Tag color={tone}>{t('status_' + value, { defaultValue: t('status_unknown') })}</Tag>;
}

export function Switcher({ items, current, select }: {
  items: readonly string[]; current: string; select: (item: string) => void;
}) {
  const { t } = useTranslation('inspection');
  return <div className="fleet-switch">
    {items.map(item => <button type="button" key={item} aria-pressed={current === item}
      onClick={() => select(item)}>{t(item)}</button>)}
  </div>;
}

export function Pages({ page, total, select }: { page: number; total: number; select: (n: number) => void }) {
  return <Pagination className="fleet-pages" size="small" current={page} onChange={select} total={total}
    pageSize={pageSize} responsive hideOnSinglePage showSizeChanger={false} />;
}

export function Facts({ items }: { items: [string, ReactNode][] }) {
  return <dl className="fleet-facts">
    {items.map(([label, text]) => <div key={label}><dt>{label}</dt><dd>{text ?? '—'}</dd></div>)}
  </dl>;
}
