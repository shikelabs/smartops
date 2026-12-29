import { translate } from '../i18n';
import { useEffect, useState } from 'react';
import { Button, DatePicker, Descriptions, Drawer, Empty, Form, Input, Select, Space, Table, Tag, Tooltip } from 'antd';
import { Download, Filter, RotateCcw } from 'lucide-react';
import { formatChinaTime } from '../time';

type ApiRequest = <T>(url: string, options?: RequestInit) => Promise<T>;

type OperationRow = {
  audit_id: number;
  event_type: string;
  actor_name: string;
  actor_role?: string | null;
  source: string;
  action: string;
  object_type?: string | null;
  object_id?: string | null;
  result: string;
  risk_level?: string | null;
  source_ip?: string | null;
  summary: string;
  created_at: string;
  payload?: Record<string, unknown>;
};

type OperationResponse = {
  items: OperationRow[];
  total: number;
  page: number;
  page_size: number;
};

type DateValue = {
  startOf: (unit: 'day') => DateValue;
  add: (amount: number, unit: 'day') => DateValue;
  toISOString: () => string;
};

type FilterValues = {
  range?: [DateValue, DateValue];
  actor?: string;
  object?: string;
  source?: string;
  action?: string;
  result?: string;
};

const sourceText = (): Record<string, string> => ({
  api: translate('administration'),
  console: translate('console'),
  im: translate('messaging'),
  scheduler: translate('scheduledTask'),
  worker: translate('backgroundTask'),
  system: translate('system'),
  legacy: translate('historicalData'),
});

const resultText = (): Record<string, string> => ({
  success: translate('successful'),
  failed: translate('failed'),
  skipped: translate('skipped'),
  neutral: translate('recorded'),
});

const riskText = (): Record<string, string> => ({ low: translate('low'), medium: translate('medium'), high: translate('high'), critical: translate('critical') });

function queryString(filters: FilterValues, page = 1, pageSize = 20) {
  const params = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
  if (filters.range?.[0]) params.set('start', filters.range[0].startOf('day').toISOString());
  if (filters.range?.[1]) params.set('end', filters.range[1].add(1, 'day').startOf('day').toISOString());
  for (const key of ['actor', 'object', 'source', 'action', 'result'] as const) {
    const value = filters[key]?.trim();
    if (value) params.set(key, value);
  }
  return params.toString();
}

function resultColor(value: string) {
  if (value === 'success') return 'green';
  if (value === 'failed') return 'red';
  if (value === 'skipped') return 'gold';
  return 'default';
}

function riskColor(value?: string | null) {
  if (value === 'critical' || value === 'high') return 'red';
  if (value === 'medium') return 'gold';
  if (value === 'low') return 'blue';
  return 'default';
}

export function OperationHistory({ request }: { request: ApiRequest }) {
  const [form] = Form.useForm<FilterValues>();
  const [filters, setFilters] = useState<FilterValues>({});
  const [rows, setRows] = useState<OperationRow[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [loading, setLoading] = useState(true);
  const [detail, setDetail] = useState<OperationRow | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  async function load(nextFilters = filters, nextPage = page, nextPageSize = pageSize) {
    setLoading(true);
    try {
      const response = await request<OperationResponse>(`/api/operations?${queryString(nextFilters, nextPage, nextPageSize)}`);
      setRows(response.items);
      setTotal(response.total);
      setPage(response.page);
      setPageSize(response.page_size);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load({}, 1, 20);
  }, []);

  async function openDetail(row: OperationRow) {
    setDetail(row);
    setDetailLoading(true);
    try {
      setDetail(await request<OperationRow>(`/api/operations/${row.audit_id}`));
    } finally {
      setDetailLoading(false);
    }
  }

  function exportCsv() {
    const params = new URLSearchParams(queryString(filters, 1, 200));
    params.delete('page');
    params.delete('page_size');
    window.location.assign(`/api/operations/export?${params.toString()}`);
  }

  return (
    <section className="operation-history" aria-label={translate('activityLabel')}>
      <Form
        form={form}
        className="operation-filters"
        layout="vertical"
        onFinish={(values) => {
          setFilters(values);
          setPage(1);
          void load(values, 1, pageSize);
        }}
      >
        <Form.Item name="range" label={translate('timeRange')}><DatePicker.RangePicker allowClear /></Form.Item>
        <Form.Item name="actor" label={translate('actor')}><Input allowClear placeholder={translate('nameOrAccount')} /></Form.Item>
        <Form.Item name="object" label={translate('target')}><Input allowClear placeholder={translate('typeOrId')} /></Form.Item>
        <Form.Item name="source" label={translate('source')}><Select allowClear options={Object.entries(sourceText()).map(([value, label]) => ({ value, label }))} /></Form.Item>
        <Form.Item name="result" label={translate('result')}><Select allowClear options={Object.entries(resultText()).map(([value, label]) => ({ value, label }))} /></Form.Item>
        <Form.Item name="action" label={translate('actionLabel')}><Input allowClear placeholder={translate('exampleAssetUpdate')} /></Form.Item>
        <div className="operation-filter-actions">
          <Tooltip title={translate('resetFilters')}><Button icon={<RotateCcw size={16} />} onClick={() => { form.resetFields(); setFilters({}); void load({}, 1, pageSize); }} /></Tooltip>
          <Button htmlType="submit" type="primary" icon={<Filter size={16} />}>{translate('filter')}</Button>
          <Button icon={<Download size={16} />} onClick={exportCsv}>{translate('export')}</Button>
        </div>
      </Form>

      <Table
        rowKey="audit_id"
        size="small"
        loading={loading}
        dataSource={rows}
        locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={translate('noActivity')} /> }}
        scroll={{ x: 1060 }}
        pagination={{
          current: page,
          pageSize,
          total,
          showSizeChanger: true,
          showTotal: (value) => translate('totalRecords', { v0: value }),
          onChange: (nextPage, nextPageSize) => void load(filters, nextPage, nextPageSize),
        }}
        columns={[
          { title: translate('time'), dataIndex: 'created_at', width: 168, render: formatChinaTime },
          { title: translate('actor'), dataIndex: 'actor_name', width: 110 },
          { title: translate('source'), dataIndex: 'source', width: 96, render: (value: string) => sourceText()[value] ?? value },
          { title: translate('actions'), dataIndex: 'summary', width: 240, ellipsis: { showTitle: false }, render: (value: string) => <Tooltip title={value}>{value}</Tooltip> },
          { title: translate('object'), width: 180, render: (_, row) => row.object_id ? `${row.object_type ?? '-'} / ${row.object_id}` : row.object_type ?? '-' },
          { title: translate('risk'), dataIndex: 'risk_level', width: 76, render: (value: string | null) => value ? <Tag color={riskColor(value)}>{riskText()[value] ?? value}</Tag> : '-' },
          { title: translate('result'), dataIndex: 'result', width: 86, render: (value: string) => <Tag color={resultColor(value)}>{resultText()[value] ?? value}</Tag> },
          { title: translate('detailsAction'), fixed: 'right', width: 78, render: (_, row) => <Button type="link" size="small" onClick={() => void openDetail(row)}>{translate('view')}</Button> },
        ]}
      />

      <Drawer title={translate('actionDetails')} width="min(640px, 100vw)" open={Boolean(detail)} loading={detailLoading} onClose={() => setDetail(null)}>
        {detail ? <Space direction="vertical" size={16} className="full-width">
          <Descriptions bordered size="small" column={1}>
            <Descriptions.Item label={translate('time')}>{formatChinaTime(detail.created_at)}</Descriptions.Item>
            <Descriptions.Item label={translate('actor')}>{detail.actor_name}</Descriptions.Item>
            <Descriptions.Item label={translate('source')}>{sourceText()[detail.source] ?? detail.source}</Descriptions.Item>
            <Descriptions.Item label={translate('actionLabel')}>{detail.action}</Descriptions.Item>
            <Descriptions.Item label={translate('object')}>{detail.object_type ?? '-'} / {detail.object_id ?? '-'}</Descriptions.Item>
            <Descriptions.Item label={translate('result')}><Tag color={resultColor(detail.result)}>{resultText()[detail.result] ?? detail.result}</Tag></Descriptions.Item>
            <Descriptions.Item label={translate('summary')}>{detail.summary}</Descriptions.Item>
            <Descriptions.Item label={translate('sourceAddress')}>{detail.source_ip ?? '-'}</Descriptions.Item>
          </Descriptions>
          <pre className="code-block">{JSON.stringify(detail.payload ?? {}, null, 2)}</pre>
        </Space> : null}
      </Drawer>
    </section>
  );
}
