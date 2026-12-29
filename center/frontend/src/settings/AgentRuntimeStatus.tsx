import { useEffect, useState } from 'react';
import { Alert, Button, Descriptions, Skeleton, Space, Tag, Typography } from 'antd';
import { RefreshCcw } from 'lucide-react';
import { useLanguage } from '../i18n';

type Stage = 'off' | 'shadow' | 'diagnosis' | 'active';
type RuntimeStatus = {
  runtime_mode: Stage;
  requested_mode?: Stage;
  approved_stage?: Stage;
  action_stage?: boolean;
  eligible_handlers?: string[];
  max_model_calls?: number;
  diagnosis_locale?: 'zh-CN' | 'en-US' | null;
  max_followup_rounds?: number;
  task_counts: Record<string, number>;
};

type Props = { request: <T>(url: string, options?: RequestInit) => Promise<T> };

export function AgentRuntimeStatus({ request }: Props) {
  const { t } = useLanguage();
  const [data, setData] = useState<RuntimeStatus>();
  const [failed, setFailed] = useState(false);
  const [reload, setReload] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    setFailed(false);
    setData(undefined);
    request<RuntimeStatus>('/api/agent/runtime/status', { cache: 'no-store', signal: controller.signal })
      .then((result) => {
        if (controller.signal.aborted) return;
        if (['off', 'shadow', 'diagnosis', 'active'].includes(result?.runtime_mode) && result.task_counts) setData(result);
        else setFailed(true);
      })
      .catch(() => { if (!controller.signal.aborted) setFailed(true); });
    return () => controller.abort();
  }, [request, reload]);

  const roles = data?.eligible_handlers;
  const tasks = data?.task_counts;
  return <section className="system-settings" aria-label={t('runtimeTitle')}>
    <div className="settings-section">
      <div className="settings-heading">
        <div>
          <Typography.Title level={5}>{t('runtimeTitle')}</Typography.Title>
          <Typography.Text type="secondary">{t('runtimeIntro')}</Typography.Text>
        </div>
        <Button loading={!failed && !data} icon={<RefreshCcw size={16} />} onClick={() => setReload(value => value + 1)}>
          {t('refresh')}
        </Button>
      </div>
      {failed ? <Alert type="error" showIcon message={t('runtimeFailure')} /> : !data ? <Skeleton active /> : <>
        <Descriptions bordered size="small" column={{ xs: 1, sm: 1, md: 3 }}>
          <Descriptions.Item label={t('runtimeRequested')}>{data.requested_mode ?? '—'}</Descriptions.Item>
          <Descriptions.Item label={t('runtimeApproved')}>{data.approved_stage ?? '—'}</Descriptions.Item>
          <Descriptions.Item label={t('runtimeEffective')}><Tag color="blue">{data.runtime_mode}</Tag></Descriptions.Item>
        </Descriptions>
        <Alert className="system-settings-details" showIcon type="info" message={t('runtimeStage_' + data.runtime_mode)} />
      </>}
    </div>
    {data && (!data.requested_mode || !data.approved_stage || !Array.isArray(roles) || data.action_stage === undefined
      ? <Alert type="warning" showIcon message={t('runtimeOlder')} />
      : <div className="settings-section">
        <div className="settings-heading"><Typography.Title level={5}>{t('runtimeEligible')}</Typography.Title></div>
        <Space direction="vertical" size={12}>
          <Space wrap>{roles.map(role => <Tag key={role}>{t('agentRole_' + role, { defaultValue: role })}</Tag>)}</Space>
          {!data.action_stage && <Typography.Text>{t('runtimeActionBlocked')}</Typography.Text>}
          {data.max_model_calls != null && data.max_followup_rounds != null &&
            <Typography.Text>{t('runtimeBudget', { calls: data.max_model_calls, rounds: data.max_followup_rounds })}</Typography.Text>}
          <Typography.Text type="secondary">
            {data.diagnosis_locale === 'en-US' ? t('runtimeEnglishDiagnosis') : data.diagnosis_locale === 'zh-CN'
              ? t('runtimeChineseDiagnosis') : t('runtimeLegacyDiagnosis')}
          </Typography.Text>
          {!roles.includes('diagnosis') && <Typography.Text type="secondary">{t('runtimeNoModel')}</Typography.Text>}
        </Space>
      </div>)}
    {tasks && <div className="settings-section">
      <div className="settings-heading"><Typography.Title level={5}>{t('runtimeTasks')}</Typography.Title></div>
      <Descriptions bordered size="small" column={{ xs: 1, sm: 2, md: 2, lg: 2, xl: 4, xxl: 4 }}>
        <Descriptions.Item label={t('runtimeQueued')}>{tasks.queued ?? 0}</Descriptions.Item>
        <Descriptions.Item label={t('runtimeRunning')}>{(tasks.claimed ?? 0) + (tasks.running ?? 0)}</Descriptions.Item>
        <Descriptions.Item label={t('runtimeWaiting')}>{tasks.waiting_external ?? 0}</Descriptions.Item>
        <Descriptions.Item label={t('runtimeFailed')}>{tasks.failed ?? 0}</Descriptions.Item>
      </Descriptions>
    </div>}
  </section>;
}
