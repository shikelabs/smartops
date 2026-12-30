import { useEffect, useState } from 'react';
import { Alert, Button, Drawer, Space, Spin, Tag, Typography } from 'antd';
import { RefreshCw } from 'lucide-react';
import { translate, useLanguage } from '../i18n';
import { formatChinaTime } from '../time';
import type { IMChannelRow } from './MessageIntegration';

const kinds = {
  inspection: 'deliveryInspection', new: 'deliveryNew', severity_upgrade: 'deliverySeverity', approval: 'deliveryApproval', recovery: 'deliveryRecovery',
};
const statuses = {
  pending: ['deliveryPending', 'default'], queued: ['deliveryQueued', 'blue'], sending: ['deliverySending', 'blue'],
  retryable: ['deliveryRetryable', 'orange'], failed: ['deliveryFailed', 'red'],
  delivered: ['deliveryDelivered', 'green'], superseded: ['deliverySuperseded', 'default'],
};
const errors = {
  queue_unavailable: 'deliveryQueue', target_unavailable: 'deliveryUnavailable', timeout: 'deliveryTimeout',
  claim_expired: 'deliveryExpired', provider_error: 'deliveryProvider', superseded: 'deliveryChanged',
};

type Delivery = {
  kind: keyof typeof kinds;
  status: keyof typeof statuses;
  error: keyof typeof errors | null;
  attempts: number;
  locale: string;
  updated_at: string;
};

function lookup<T>(labels: Record<string, T>, key: string, fallback: T): T {
  return Object.prototype.hasOwnProperty.call(labels, key) ? labels[key] : fallback;
}

function parseHistory(data: unknown): Delivery[] {
  const items = (data as { items?: Delivery[] })?.items;
  if (!Array.isArray(items) || items.length > 30 || items.some(item =>
    !item || !Number.isInteger(item.attempts) || item.attempts < 0 ||
    typeof item.updated_at !== 'string' || !Number.isFinite(Date.parse(item.updated_at))
  )) throw new Error('Invalid delivery history');
  return items;
}

export function GroupDeliveryHistory({ channel, request, onClose }: {
  channel: IMChannelRow;
  request: (url: string, init?: RequestInit) => Promise<unknown>;
  onClose: () => void;
}) {
  const { t } = useLanguage();
  const [items, setItems] = useState<Delivery[] | 'failed' | null>(null);
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setItems(null);
    request(`/api/im/channels/${encodeURIComponent(channel.channel_id)}/deliveries`,
      { signal: controller.signal, cache: 'no-store' })
      .then(parseHistory)
      .then(rows => { if (!controller.signal.aborted) setItems(rows); })
      .catch(() => { if (!controller.signal.aborted) setItems('failed'); });
    return () => controller.abort();
  }, [channel.channel_id, request, revision]);

  return (
    <Drawer open width="min(520px, 100vw)" onClose={onClose} title={t('deliveryHistory')}
      extra={<Button icon={<RefreshCw size={14} />} loading={items === null}
        onClick={() => setRevision(value => value + 1)}>{t('refresh')}</Button>}>
      <Space direction="vertical" size={4}>
        <strong>{translate(channel.channel_type)} · {channel.channel_id}</strong>
        <Typography.Text type="secondary">{t('deliveryHistoryIntro')}</Typography.Text>
      </Space>
      <div className="delivery-history" aria-live="polite" aria-busy={items === null}>
        {items === null ? <Spin /> : items === 'failed' ?
          <Alert type="warning" showIcon message={t('deliveryHistoryUnavailable')} /> :
          items.length === 0 ? <Typography.Text type="secondary">{t('deliveryHistoryEmpty')}</Typography.Text> :
          <ol>{items.map((item, index) => {
            const [label, color] = lookup(statuses, item.status, ['deliveryUnknown', 'default']);
            return (
              <li key={index}>
                <Space wrap>
                  <strong>{t(lookup(kinds, item.kind, 'deliveryUnknown'))}</strong>
                  <Tag color={color}>{t(label)}</Tag>
                </Space>
                <span>
                  {t('deliveryUpdated', { time: formatChinaTime(item.updated_at) })} · {t('deliveryAttempts', { count: item.attempts })}
                  {' · '}{t(item.locale === 'en-US' ? 'deliveryEnglish' : 'deliveryChinese')}
                </span>
                {item.error && <div>{t(lookup(errors, item.error, 'deliveryProvider'))}</div>}
              </li>
            );
          })}</ol>}
      </div>
    </Drawer>
  );
}
