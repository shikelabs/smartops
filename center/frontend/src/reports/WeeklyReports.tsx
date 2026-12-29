import { useEffect, useState } from 'react';
import { Alert, Button, Card, Drawer, Space, Statistic, Table } from 'antd';
import { useLanguage } from '../i18n';
import { formatChinaTime } from '../time';

export type WeeklyReportRow = {
  report_id: string;
  week_start: string;
  health_score: number;
  content_markdown: string;
  stats?: {
    problems_found?: number;
    problems_handled?: number;
    manual_operations_count?: number;
  };
};

type Props = {
  reports: WeeklyReportRow[];
  loading: boolean;
  working: boolean;
  request: <T>(url: string, options?: RequestInit) => Promise<T>;
  runAction: (notice: string, action: () => Promise<unknown>, refresh?: boolean) => Promise<unknown>;
  generate: () => Promise<unknown>;
};

function reportUrl(id: string) {
  return '/api/reports/weekly/' + encodeURIComponent(id);
}

export function WeeklyReports({ reports, loading, working, request, runAction, generate }: Props) {
  const { language, t } = useLanguage();
  const [selected, setSelected] = useState<string>();
  const [preview, setPreview] = useState<{ url: string; content?: string }>();
  const url = selected ? reportUrl(selected) + '?locale=' + language : undefined;
  const latest = reports[0]?.stats;
  useEffect(() => {
    if (!url) return;
    const controller = new AbortController();
    request<WeeklyReportRow>(url, { signal: controller.signal }).then((report) => {
      if (!controller.signal.aborted) setPreview({ url, content: report.content_markdown });
    }).catch(() => {
      if (!controller.signal.aborted) setPreview({ url });
    });
    return () => controller.abort();
  }, [request, url]);

  return <>
    <div className="summary-grid">
      <Card size="small" loading={loading}><Statistic title={t('reportHistory')} value={reports.length} /></Card>
      <Card size="small" loading={loading}><Statistic title={t('problemsFound')} value={latest?.problems_found ?? 0} /></Card>
      <Card size="small" loading={loading}><Statistic title={t('problemsHandled')} value={latest?.problems_handled ?? 0} /></Card>
      <Card size="small" loading={loading}><Statistic title={t('manualOperations')} value={latest?.manual_operations_count ?? 0} /></Card>
    </div>
    <section className="single-panel">
      <Card title={t('reportsList')} size="small" loading={loading}
        extra={<Button type="primary" loading={working} onClick={() => runAction(t('reportCreated'), generate)}>{t('reportGenerate')}</Button>}>
        <Table rowKey="report_id" size="small" pagination={false} dataSource={reports} scroll={{ x: 860 }}
          columns={[
            { title: t('reportId'), dataIndex: 'report_id' },
            { title: t('weekStart'), dataIndex: 'week_start', render: formatChinaTime },
            { title: t('problemsFound'), render: (_, row) => row.stats?.problems_found ?? 0 },
            { title: t('problemsHandled'), render: (_, row) => row.stats?.problems_handled ?? 0 },
            { title: t('manualOperations'), render: (_, row) => row.stats?.manual_operations_count ?? 0 },
            {
              title: t('actions'),
              render: (_, row) => <Space size={6} wrap>
                <Button size="small" onClick={() => setSelected(row.report_id)}>{t('viewReport')}</Button>
                <Button size="small" loading={working} onClick={() => runAction(t('reportCopied'), async () => {
                  const data = await request<WeeklyReportRow>(reportUrl(row.report_id) + '?locale=' + language);
                  await navigator.clipboard.writeText(data.content_markdown);
                }, false)}>{t('copy')}</Button>
                <Button size="small" href={reportUrl(row.report_id) + '/export?format=markdown&locale=' + language}>Markdown</Button>
                <Button size="small" href={reportUrl(row.report_id) + '/export?format=html&locale=both'}>{t('exportBoth')}</Button>
              </Space>,
            },
          ]}
        />
      </Card>
    </section>
    <Drawer title={t('weekly') + ' · ' + selected} width="min(740px, 100vw)" open={!!url}
      onClose={() => { setSelected(undefined); setPreview(undefined); }}>
      {!preview || preview.url !== url ? <Card loading /> : preview.content === undefined
        ? <Alert type="error" message={t('reportUnavailable')} />
        : <pre className="code-block">{preview.content}</pre>}
    </Drawer>
  </>;
}
