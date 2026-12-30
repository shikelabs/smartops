import { translate, useLanguage } from '../i18n';
import { HostEvidence } from '../inspections/HostEvidence';
import { useEffect, useMemo, useState } from 'react';
import {
  Button,
  Alert,
  AutoComplete,
  Descriptions,
  Drawer,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Segmented,
  Select,
  Space,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Tree,
  Typography,
} from 'antd';
import type { DataNode } from 'antd/es/tree';
import { ClipboardCopy, FolderTree, ListPlus, ListTree, Pencil, Plus, Settings2, Trash2 } from 'lucide-react';
import { AssetCredentialBindings } from './AssetCredentialBindings';
import { AssetBatchEntry } from './AssetBatchEntry';
import { AssetRelatedRecords } from './AssetRelatedRecords';
import type { RelatedActionRun, RelatedApproval, RelatedCollectionJob, RelatedCollectionRun, RelatedIncident } from './AssetRelatedRecords';

export type AssetRow = {
  asset_id: string;
  hostname: string;
  ip: string;
  ssh_port: number;
  asset_type: string;
  os_type: string;
  credential_id?: string | null;
  tags: string[];
  health_status: string;
  platform_id?: string | null;
  platform_name?: string | null;
  node_id?: string | null;
  node_path?: string | null;
  created_at?: string | null;
};

export type CredentialRow = {
  credential_id: string;
  name: string;
  username: string;
  auth_type: string;
  is_active: boolean;
  is_configured: boolean;
  secret_mask: string;
  created_at?: string | null;
  updated_at?: string | null;
  binding_count: number;
};

type AssetPlatform = {
  platform_id: string;
  name: string;
  category: string;
  protocols: string[];
  default_port: number | null;
  field_schema: unknown;
  capability_level: string;
  builtin: boolean;
  enabled: boolean;
  asset_count: number;
};

type AssetNode = {
  node_id: string;
  name: string;
  parent_id?: string | null;
  path: string;
  asset_count: number;
};

type AssetFormValues = {
  hostname: string;
  ip: string;
  ssh_port: number;
  platform_id: string;
  node_id?: string;
  tags?: string;
  login_account?: string;
  credential_id?: string;
  password?: string;
};
type PlatformFormValues = { platform_id: string; name: string; category: string; protocols: string[]; default_port?: number; field_schema?: string; enabled?: boolean };
type NodeFormValues = { name: string; parent_id?: string };
type ApiRequest = <T>(url: string, options?: RequestInit) => Promise<T>;

type Props = {
  assets: AssetRow[];
  credentials: CredentialRow[];
  collectionJobs: RelatedCollectionJob[];
  collectionRuns: RelatedCollectionRun[];
  incidents: RelatedIncident[];
  approvals: RelatedApproval[];
  actionRuns: RelatedActionRun[];
  role: 'system_admin' | 'operations_user';
  loading: boolean;
  working: boolean;
  request: ApiRequest;
  runAction: (successMessage: string, action: () => Promise<unknown>, refresh?: boolean) => Promise<unknown>;
  copyText: (text: string, labelText?: string) => Promise<void>;
};

const categoryText = (): Record<string, string> => ({
  host: translate('host'),
  network: translate('networkDevice'),
  database: translate('database'),
  middleware: translate('middleware'),
  container: translate('container'),
  cloud: translate('cloudResource'),
  web: translate('webService'),
});

const capabilityText = (): Record<string, string> => ({
  managed: translate('inventoryOnly'),
  monitoring: translate('monitoring'),
  inspection: translate('inspections'),
  execution: translate('executionEnabled'),
});

const healthText = (): Record<string, string> => ({
  healthy: translate('healthy'),
  warning: translate('needsAttention'),
  unreachable: translate('signInCheckFailed'),
  unknown: translate('unknown'),
  failed: translate('abnormal'),
});

function label(map: Record<string, string>, value?: string | null) {
  if (!value) return '-';
  return map[value] ?? value;
}

function healthColor(value: string) {
  if (value === 'healthy') return 'green';
  if (value === 'warning') return 'gold';
  if (value === 'failed') return 'red';
  return 'default';
}

function jsonRequest(method: 'POST' | 'PATCH' | 'DELETE', body?: unknown): RequestInit {
  return body === undefined
    ? { method }
    : { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
}

function splitTags(value?: string) {
  return value ? value.split(/[,，]/).map((item) => item.trim()).filter(Boolean) : [];
}

function parseFieldSchema(value?: string): Record<string, unknown> {
  if (!value?.trim()) return {};
  const parsed: unknown = JSON.parse(value);
  if (!parsed || Array.isArray(parsed) || typeof parsed !== 'object') throw new Error('field_schema must be an object');
  return parsed as Record<string, unknown>;
}

function buildNodeTree(nodes: AssetNode[]): DataNode[] {
  const byParent = new Map<string, AssetNode[]>();
  const knownIds = new Set(nodes.map((node) => node.node_id));
  nodes.forEach((node) => {
    const parent = node.parent_id && knownIds.has(node.parent_id) ? node.parent_id : '__root__';
    byParent.set(parent, [...(byParent.get(parent) ?? []), node]);
  });
  const makeChildren = (parent: string): DataNode[] => (byParent.get(parent) ?? []).map((node) => ({
    key: node.node_id,
    title: <span>{node.name} <Typography.Text type="secondary">{node.asset_count}</Typography.Text></span>,
    children: makeChildren(node.node_id),
  }));
  return makeChildren('__root__');
}

function platformTree(platforms: AssetPlatform[]): DataNode[] {
  const groups = new Map<string, AssetPlatform[]>();
  platforms.forEach((platform) => groups.set(platform.category, [...(groups.get(platform.category) ?? []), platform]));
  return [...groups.entries()].map(([category, items]) => ({
    key: `category:${category}`,
    title: label(categoryText(), category),
    selectable: false,
    children: items.map((platform) => ({
      key: `platform:${platform.platform_id}`,
      title: <span>{platform.name} <Typography.Text type="secondary">{platform.asset_count}</Typography.Text></span>,
    })),
  }));
}

export function AssetManagement({ assets, credentials, collectionJobs, collectionRuns, incidents, approvals, actionRuns, role, loading, working, request, runAction, copyText }: Props) {
  const [platforms, setPlatforms] = useState<AssetPlatform[]>([]);
  const [nodes, setNodes] = useState<AssetNode[]>([]);
  const [structureLoading, setStructureLoading] = useState(true);
  const [structureError, setStructureError] = useState<string | null>(null);
  const [filterMode, setFilterMode] = useState<'organization' | 'type'>('organization');
  const [search, setSearch] = useState('');
  const [selectedPlatformId, setSelectedPlatformId] = useState<string | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [assetEditor, setAssetEditor] = useState<AssetRow | 'new' | null>(null);
  const [assetDetail, setAssetDetail] = useState<AssetRow | null>(null);
  const [platformDrawer, setPlatformDrawer] = useState(false);
  const [nodeDrawer, setNodeDrawer] = useState(false);
  const [platformEditor, setPlatformEditor] = useState<AssetPlatform | 'new' | null>(null);
  const [nodeEditor, setNodeEditor] = useState<AssetNode | 'new' | null>(null);
  const [assetBatchOpen, setAssetBatchOpen] = useState(false);
  const [assetForm] = Form.useForm<AssetFormValues>();
  const [platformForm] = Form.useForm<PlatformFormValues>();
  const [nodeForm] = Form.useForm<NodeFormValues>();
  const { t } = useLanguage();
  const readonly = role !== 'system_admin' && role !== 'operations_user';
  const selectedCredentialId = Form.useWatch('credential_id', assetForm);
  const credentialOptions = useMemo(() => credentials
    .filter((credential) => credential.is_active && credential.auth_type === 'password')
    .map((credential) => ({
      key: credential.credential_id,
      value: credential.username,
      label: `${credential.name}（${credential.username}）`,
      credentialId: credential.credential_id,
    })), [credentials]);

  const loadStructure = async () => {
    setStructureLoading(true);
    try {
      const [platformResponse, nodeResponse] = await Promise.all([
        request<{ items: AssetPlatform[] }>('/api/asset-platforms'),
        request<{ items: AssetNode[] }>('/api/asset-nodes'),
      ]);
      setPlatforms(platformResponse.items);
      setNodes(nodeResponse.items);
      setStructureError(null);
    } catch {
      setStructureError(translate('couldNotLoadThePlatformOrOrganization'));
    } finally {
      setStructureLoading(false);
    }
  };

  useEffect(() => {
    void loadStructure();
  }, []);

  useEffect(() => {
    setAssetDetail((current) => current ? assets.find((asset) => asset.asset_id === current.asset_id) ?? current : null);
  }, [assets]);

  const filteredAssets = useMemo(() => {
    const query = search.trim().toLocaleLowerCase();
    return assets.filter((asset) => {
      if (selectedPlatformId && asset.platform_id !== selectedPlatformId) return false;
      if (selectedNodeId && asset.node_id !== selectedNodeId) return false;
      if (!query) return true;
      return [asset.hostname, asset.ip, asset.platform_name, asset.node_path, asset.asset_id]
        .filter(Boolean)
        .some((value) => String(value).toLocaleLowerCase().includes(query));
    });
  }, [assets, search, selectedNodeId, selectedPlatformId]);

  async function mutate(message: string, action: () => Promise<unknown>, reloadStructure = true) {
    const result = await runAction(message, action);
    if (result !== null && reloadStructure) void loadStructure();
    return result;
  }

  function openAssetEditor(asset: AssetRow | 'new') {
    setAssetEditor(asset);
    if (asset === 'new') {
      assetForm.resetFields();
      assetForm.setFieldsValue({ ssh_port: 22, platform_id: 'host_linux' });
      return;
    }
    assetForm.setFieldsValue({
      hostname: asset.hostname,
      ip: asset.ip,
      ssh_port: asset.ssh_port,
      platform_id: asset.platform_id ?? asset.asset_type,
      node_id: asset.node_id ?? undefined,
      tags: asset.tags.join('，'),
    });
  }

  function openPlatformEditor(platform: AssetPlatform | 'new') {
    setPlatformEditor(platform);
    if (platform === 'new') {
      platformForm.resetFields();
      platformForm.setFieldsValue({ category: 'host', protocols: ['ssh'], default_port: 22, enabled: true, field_schema: '{}' });
      return;
    }
    platformForm.setFieldsValue({
      name: platform.name,
      category: platform.category,
      protocols: platform.protocols,
      default_port: platform.default_port ?? undefined,
      enabled: platform.enabled,
      field_schema: JSON.stringify(platform.field_schema ?? {}, null, 2),
    });
  }

  function onPlatformChange(platformId: string) {
    const platform = platforms.find((item) => item.platform_id === platformId);
    if (platform?.default_port) assetForm.setFieldValue('ssh_port', platform.default_port);
  }

  function openNodeEditor(node: AssetNode | 'new') {
    setNodeEditor(node);
    nodeForm.resetFields();
    nodeForm.setFieldsValue(node === 'new' ? {} : { name: node.name, parent_id: node.parent_id ?? undefined });
  }

  return (
    <section className="asset-management" aria-label={translate('assets')}>
      <div className="asset-toolbar">
        <Space wrap>
          {!readonly ? <Button type="primary" icon={<Plus size={16} />} onClick={() => openAssetEditor('new')}>{translate('addAsset')}</Button> : null}
          {!readonly ? <Button icon={<ListPlus size={16} />} onClick={() => setAssetBatchOpen(true)}>{translate('bulkEntry')}</Button> : null}
          {!readonly ? <Button icon={<Settings2 size={16} />} onClick={() => setPlatformDrawer(true)}>{translate('platforms')}</Button> : null}
          {!readonly ? <Button icon={<FolderTree size={16} />} onClick={() => setNodeDrawer(true)}>{translate('nodes')}</Button> : null}
        </Space>
        <Input.Search allowClear value={search} onChange={(event) => setSearch(event.target.value)} placeholder={translate('searchByNameAddressPlatformOrNode')} className="asset-search" />
      </div>

      <div className="asset-workspace">
        <aside className="asset-filter-pane">
          <Segmented
            block
            value={filterMode}
            onChange={(value) => {
              setFilterMode(value as 'organization' | 'type');
              setSelectedNodeId(null);
              setSelectedPlatformId(null);
            }}
            options={[{ value: 'organization', label: translate('organization') }, { value: 'type', label: translate('type') }]}
          />
          <div className="asset-filter-heading"><ListTree size={15} />{filterMode}</div>
          {structureError ? <Alert type="warning" showIcon message={structureError} /> : null}
          {structureLoading ? <Typography.Text type="secondary">{translate('loadingTree')}</Typography.Text> : <Tree
            blockNode
            showLine
            className="asset-filter-tree"
            treeData={filterMode === 'organization' ? buildNodeTree(nodes) : platformTree(platforms)}
            selectedKeys={filterMode === 'organization' ? selectedNodeId ? [selectedNodeId] : [] : selectedPlatformId ? [`platform:${selectedPlatformId}`] : []}
            onSelect={(keys) => {
              const key = String(keys[0] ?? '');
              if (filterMode === 'organization') setSelectedNodeId(key || null);
              if (filterMode === 'type' && key.startsWith('platform:')) setSelectedPlatformId(key.slice('platform:'.length));
            }}
          />}
          {(selectedNodeId || selectedPlatformId) ? <Button type="link" size="small" onClick={() => { setSelectedNodeId(null); setSelectedPlatformId(null); }}>{translate('clearFilters')}</Button> : null}
        </aside>

        <div className="asset-table-pane">
          <Table
            rowKey="asset_id"
            size="small"
            loading={loading}
            scroll={{ x: 980 }}
            pagination={{ size: 'small', pageSize: 20, showSizeChanger: false, showTotal: (total) => translate('totalAssets', { v0: total }) }}
            dataSource={filteredAssets}
            columns={[
              { title: translate('name'), dataIndex: 'hostname', width: 150, render: (value: string, row: AssetRow) => <Button type="link" className="asset-name-link" onClick={() => setAssetDetail(row)}>{value}</Button> },
              { title: translate('address'), dataIndex: 'ip', width: 148 },
              { title: translate('port'), dataIndex: 'ssh_port', width: 74 },
              { title: translate('platform'), dataIndex: 'platform_name', width: 128, render: (value: string | null, row: AssetRow) => value || label(categoryText(), row.asset_type) },
              { title: translate('node'), dataIndex: 'node_path', width: 170, render: (value: string | null) => value || '-' },
              { title: translate('status'), dataIndex: 'health_status', width: 94, render: (value: string) => <Tag color={healthColor(value)}>{label(healthText(), value)}</Tag> },
              { title: translate('technicalId'), dataIndex: 'asset_id', width: 150, render: (value: string) => <Typography.Text code>{value}</Typography.Text> },
              {
                title: translate('actions'), fixed: 'right', width: readonly ? 92 : 176,
                render: (_, row: AssetRow) => (
                  <Space size={4}>
                    <Tooltip title={translate('copyAssetId')}><Button type="text" size="small" icon={<ClipboardCopy size={15} />} onClick={() => void copyText(row.asset_id, translate('assetId'))} /></Tooltip>
                    {!readonly ? <Tooltip title={translate('editAsset')}><Button type="text" size="small" icon={<Pencil size={15} />} onClick={() => openAssetEditor(row)} /></Tooltip> : null}
                    {!readonly ? <Popconfirm title={translate('deleteThisAsset')} description={translate('thisActionIsIrreversible')} okText={translate('delete')} cancelText={translate('cancel')} okButtonProps={{ danger: true }} onConfirm={() => void mutate(translate('assetDeleted'), () => request(`/api/assets/${row.asset_id}`, jsonRequest('DELETE')))}><Tooltip title={translate('deleteAsset')}><Button type="text" danger size="small" icon={<Trash2 size={15} />} /></Tooltip></Popconfirm> : null}
                  </Space>
                ),
              },
            ]}
          />
        </div>
      </div>

      <Drawer title={translate('addAssetsInBulk')} width={1040} rootClassName="asset-batch-drawer" open={assetBatchOpen} onClose={() => setAssetBatchOpen(false)} destroyOnClose>
        <AssetBatchEntry working={working} request={request} runAction={runAction} onCreated={loadStructure} onClose={() => setAssetBatchOpen(false)} />
      </Drawer>

      <Modal
        title={assetEditor === 'new' ? translate('addAsset') : translate('editAssetLabel', { v0: assetEditor?.hostname ?? '' })}
        width={720}
        rootClassName="asset-editor-modal"
        open={Boolean(assetEditor)}
        confirmLoading={working}
        okText={translate('save')}
        cancelText={translate('cancel')}
        onCancel={() => setAssetEditor(null)}
        onOk={() => assetForm.submit()}
      >
        <Form form={assetForm} layout="vertical" onFinish={async (values) => {
          const platformId = values.platform_id;
          const body = {
            hostname: values.hostname,
            ip: values.ip,
            ssh_port: values.ssh_port,
            platform_id: platformId,
            node_id: values.node_id,
            asset_type: platformId,
            tags: splitTags(values.tags),
          };
          let result: unknown;
          if (assetEditor === 'new') {
            const credentialId = values.credential_id?.trim();
            const item = {
              hostname: values.hostname,
              ip: values.ip,
              login_port: values.ssh_port,
              platform_id: platformId,
              node_id: values.node_id,
              tags: splitTags(values.tags),
              ...(credentialId
                ? { credential_id: credentialId }
                : { username: values.login_account?.trim(), password: values.password }),
            };
            result = await mutate(
              translate('assetSavedCheckingTheSignInMethod'),
              () => request('/api/assets/batch', jsonRequest('POST', { items: [item] })),
            );
          } else {
            result = await mutate(translate('assetUpdated'), () => request(`/api/assets/${assetEditor?.asset_id}`, jsonRequest('PATCH', body)));
          }
          if (result !== null) setAssetEditor(null);
        }}>
          <Form.Item name="hostname" label={translate('name')} rules={[{ required: true, message: translate('enterTheAssetName') }]}><Input /></Form.Item>
          <div className="asset-form-row asset-form-address-row">
            <Form.Item name="ip" label={translate('address')} rules={[{ required: true, message: translate('enterAnAddress') }]}><Input placeholder="10.0.0.10" /></Form.Item>
            <Form.Item name="ssh_port" label={translate('port')} rules={[{ required: true, message: translate('enterAPort') }]}><InputNumber min={1} max={65535} className="asset-number-input" /></Form.Item>
          </div>
          {assetEditor === 'new' ? <div className="asset-form-row asset-form-credential-row">
            <Form.Item
              name="login_account"
              label={translate('accountOrSavedCredential')}
              rules={[{ required: true, whitespace: true, message: translate('enterAnAccountOrSelectASaved') }]}
              extra={translate('enterAPasswordForANewAccount')}
            >
              <AutoComplete
                options={credentialOptions}
                placeholder={translate('enterAnAccountOrSelectASavedLabel')}
                filterOption={(inputValue, option) => String(option?.label ?? '').toLocaleLowerCase().includes(inputValue.toLocaleLowerCase())}
                onSelect={(_value, option) => {
                  assetForm.setFieldValue('credential_id', option.credentialId);
                  assetForm.setFieldValue('password', undefined);
                }}
                onChange={(value) => {
                  const currentId = assetForm.getFieldValue('credential_id');
                  const current = credentials.find((credential) => credential.credential_id === currentId);
                  if (!current || current.username !== value) assetForm.setFieldValue('credential_id', undefined);
                }}
              />
            </Form.Item>
            <Form.Item name="credential_id" hidden><Input /></Form.Item>
            <Form.Item
              name="password"
              label={translate('password')}
              dependencies={['credential_id']}
              rules={[({ getFieldValue }) => ({
                validator: async (_, value) => {
                  if (getFieldValue('credential_id') || (typeof value === 'string' && value.length > 0)) return;
                  throw new Error(translate('enterTheSignInPassword'));
                },
              })]}
            >
              <Input.Password
                autoComplete="new-password"
                disabled={Boolean(selectedCredentialId)}
                placeholder={selectedCredentialId ? translate('useSavedEncryptedCredential') : translate('enterTheSignInPassword')}
              />
            </Form.Item>
          </div> : null}
          <div className="asset-form-row asset-form-catalog-row">
            <Form.Item name="platform_id" label={translate('assetPlatform')} rules={[{ required: true, message: translate('selectAnAssetPlatform') }]}><Select options={platforms.map((platform) => ({ value: platform.platform_id, label: platform.name, disabled: !platform.enabled }))} onChange={onPlatformChange} /></Form.Item>
            <Form.Item name="node_id" label={translate('parentNode')}><Select allowClear options={nodes.map((node) => ({ value: node.node_id, label: node.path || node.name }))} /></Form.Item>
          </div>
          {assetEditor === 'new' ? <Alert className="asset-discovery-note" type="info" showIcon message={translate('theSignInCheckDetectsAndFills')} /> : null}
          <Form.Item name="tags" label={translate('tags')}><Input placeholder={translate('productionWebService')} /></Form.Item>
        </Form>
      </Modal>

      <Drawer title={assetDetail ? translate('assetDetails', { v0: assetDetail.hostname }) : translate('assetDetailsLabel')} width={680} open={Boolean(assetDetail)} onClose={() => setAssetDetail(null)}>
        {assetDetail ? <Tabs items={[
          { key: 'basic', label: translate('details'), children: <Descriptions column={1} bordered size="small">
            <Descriptions.Item label={translate('name')}>{assetDetail.hostname}</Descriptions.Item>
            <Descriptions.Item label={translate('address')}>{assetDetail.ip}</Descriptions.Item>
            <Descriptions.Item label={translate('port')}>{assetDetail.ssh_port}</Descriptions.Item>
            <Descriptions.Item label={translate('platform')}>{assetDetail.platform_name || assetDetail.platform_id || '-'}</Descriptions.Item>
            <Descriptions.Item label={translate('node')}>{assetDetail.node_path || assetDetail.node_id || '-'}</Descriptions.Item>
            <Descriptions.Item label={translate('legacyType')}>{assetDetail.asset_type}</Descriptions.Item>
            <Descriptions.Item label={translate('operatingSystem')}>{assetDetail.os_type}</Descriptions.Item>
            <Descriptions.Item label={translate('status')}><Tag color={healthColor(assetDetail.health_status)}>{label(healthText(), assetDetail.health_status)}</Tag></Descriptions.Item>
            <Descriptions.Item label={translate('technicalId')}><Typography.Text code>{assetDetail.asset_id}</Typography.Text></Descriptions.Item>
          </Descriptions> },
          ...(assetDetail.asset_type === 'host_linux' ? [{ key: 'fleet', label: t('nav_fleet'),
            children: <HostEvidence key={assetDetail.asset_id} assetId={assetDetail.asset_id} admin={role === 'system_admin'} request={request} /> }] : []),
          { key: 'credential', label: translate('credentials'), children: <AssetCredentialBindings asset={assetDetail} credentials={credentials} role={role} working={working} request={request} runAction={runAction} /> },
          { key: 'inspection', label: translate('inspectionHistory'), children: <AssetRelatedRecords kind="inspection" assetId={assetDetail.asset_id} collectionJobs={collectionJobs} collectionRuns={collectionRuns} incidents={incidents} approvals={approvals} actionRuns={actionRuns} request={request} /> },
          { key: 'incident', label: translate('relatedIncidents'), children: <AssetRelatedRecords kind="incident" assetId={assetDetail.asset_id} collectionJobs={collectionJobs} collectionRuns={collectionRuns} incidents={incidents} approvals={approvals} actionRuns={actionRuns} request={request} /> },
          { key: 'approval', label: translate('approvalsAndActions'), children: <AssetRelatedRecords kind="approval" assetId={assetDetail.asset_id} collectionJobs={collectionJobs} collectionRuns={collectionRuns} incidents={incidents} approvals={approvals} actionRuns={actionRuns} request={request} /> },
          { key: 'activity', label: translate('activity'), children: <AssetRelatedRecords kind="activity" assetId={assetDetail.asset_id} collectionJobs={collectionJobs} collectionRuns={collectionRuns} incidents={incidents} approvals={approvals} actionRuns={actionRuns} request={request} /> },
        ]} /> : null}
      </Drawer>

      <Drawer title={translate('platforms')} width={720} open={platformDrawer} onClose={() => { setPlatformDrawer(false); setPlatformEditor(null); }} extra={!readonly ? <Button type="primary" icon={<Plus size={16} />} onClick={() => openPlatformEditor('new')}>{translate('addPlatform')}</Button> : null}>
        <Table rowKey="platform_id" size="small" loading={structureLoading} pagination={false} scroll={{ x: 660 }} dataSource={platforms} columns={[
          { title: translate('name'), dataIndex: 'name', width: 150 },
          { title: translate('category'), dataIndex: 'category', width: 105, render: (value: string) => label(categoryText(), value) },
          { title: translate('protocol'), dataIndex: 'protocols', width: 120, render: (value: string[]) => value.join(' / ') || '-' },
          { title: translate('capabilities'), dataIndex: 'capability_level', width: 105, render: (value: string, row: AssetPlatform) => <Tag color={row.builtin ? 'blue' : 'default'}>{row.builtin ? label(capabilityText(), value) : translate('inventoryOnly')}</Tag> },
          { title: translate('asset'), dataIndex: 'asset_count', width: 68 },
          { title: translate('actions'), width: 108, render: (_, row: AssetPlatform) => readonly ? '-' : row.builtin ? <Tooltip title={translate('builtInPlatformsAreProtectedFromEditing')}><Space size={2}><Button type="text" size="small" disabled icon={<Pencil size={15} />} /><Button type="text" size="small" danger disabled icon={<Trash2 size={15} />} /></Space></Tooltip> : <Space size={4}><Button type="text" size="small" icon={<Pencil size={15} />} onClick={() => openPlatformEditor(row)} /><Popconfirm title={translate('deleteThisCustomPlatform')} okText={translate('delete')} cancelText={translate('cancel')} okButtonProps={{ danger: true }} onConfirm={() => void mutate(translate('customPlatformDeleted'), () => request(`/api/asset-platforms/${row.platform_id}`, jsonRequest('DELETE')))}><Button type="text" danger size="small" icon={<Trash2 size={15} />} /></Popconfirm></Space> },
        ]} />
        <Modal title={platformEditor === 'new' ? translate('addCustomPlatform') : translate('editPlatform', { v0: platformEditor?.name ?? '' })} open={Boolean(platformEditor)} confirmLoading={working} okText={translate('save')} cancelText={translate('cancel')} onCancel={() => setPlatformEditor(null)} onOk={() => platformForm.submit()}>
          <Form form={platformForm} layout="vertical" onFinish={async (values) => {
            let fieldSchema: unknown;
            try { fieldSchema = parseFieldSchema(values.field_schema); } catch { platformForm.setFields([{ name: 'field_schema', errors: [translate('fieldDefinitionsMustBeAJsonObject')] }]); return; }
            const body = {
              name: values.name,
              category: values.category,
              protocols: values.protocols,
              default_port: values.default_port,
              field_schema: fieldSchema,
              capability_level: 'inventory',
              enabled: values.enabled ?? true,
              ...(platformEditor === 'new' ? { platform_id: values.platform_id } : {}),
            };
            const result = platformEditor === 'new'
              ? await mutate(translate('customPlatformCreated'), () => request('/api/asset-platforms', jsonRequest('POST', body)))
              : await mutate(translate('customPlatformUpdated'), () => request(`/api/asset-platforms/${platformEditor?.platform_id}`, jsonRequest('PATCH', body)));
            if (result !== null) setPlatformEditor(null);
          }}>
            {platformEditor === 'new' ? <Form.Item name="platform_id" label={translate('platformId')} rules={[{ required: true, message: translate('enterAPlatformId') }, { pattern: /^[a-z][a-z0-9_]{0,63}$/, message: translate('useLowercaseLettersNumbersAndUnderscoresOnly') }]}><Input /></Form.Item> : null}
            <Form.Item name="name" label={translate('platformName')} rules={[{ required: true, message: translate('enterAPlatformName') }]}><Input /></Form.Item>
            <Form.Item name="category" label={translate('category')} rules={[{ required: true, message: translate('selectACategory') }]}><Select options={Object.entries(categoryText()).map(([value, text]) => ({ value, label: text }))} /></Form.Item>
            <Form.Item name="protocols" label={translate('protocol')} rules={[{ required: true, message: translate('selectAProtocol') }]}><Select mode="tags" options={['ssh', 'https', 'http', 'snmp', 'jdbc'].map((value) => ({ value }))} /></Form.Item>
            <Form.Item name="default_port" label={translate('defaultPort')}><InputNumber min={1} max={65535} className="asset-number-input" /></Form.Item>
            <Form.Item label={translate('capabilities')}><Tag color="default">{translate('inventoryOnly')}</Tag></Form.Item>
            <Form.Item name="field_schema" label={translate('fieldDefinitionsJson')}><Input.TextArea rows={4} /></Form.Item>
          </Form>
        </Modal>
      </Drawer>

      <Drawer title={translate('nodes')} width={680} open={nodeDrawer} onClose={() => { setNodeDrawer(false); setNodeEditor(null); }} extra={!readonly ? <Button type="primary" icon={<Plus size={16} />} onClick={() => openNodeEditor('new')}>{translate('addNode')}</Button> : null}>
        <Table rowKey="node_id" size="small" loading={structureLoading} pagination={false} scroll={{ x: 600 }} dataSource={nodes} columns={[
          { title: translate('name'), dataIndex: 'name', width: 140 },
          { title: translate('path'), dataIndex: 'path', width: 210 },
          { title: translate('asset'), dataIndex: 'asset_count', width: 72 },
          { title: translate('technicalId'), dataIndex: 'node_id', width: 150, render: (value: string) => <Typography.Text code>{value}</Typography.Text> },
          { title: translate('actions'), width: 96, render: (_, row: AssetNode) => readonly ? '-' : <Space size={4}><Button type="text" size="small" icon={<Pencil size={15} />} onClick={() => openNodeEditor(row)} /><Popconfirm title={translate('deleteThisNode')} description={translate('removeItsAssetsFirstTheServerWill')} okText={translate('delete')} cancelText={translate('cancel')} okButtonProps={{ danger: true }} onConfirm={() => void mutate(translate('nodeDeleted'), () => request(`/api/asset-nodes/${row.node_id}`, jsonRequest('DELETE')))}><Button type="text" danger size="small" icon={<Trash2 size={15} />} /></Popconfirm></Space> },
        ]} />
        <Modal title={nodeEditor === 'new' ? translate('addNode') : translate('editNode', { v0: nodeEditor?.name ?? '' })} open={Boolean(nodeEditor)} confirmLoading={working} okText={translate('save')} cancelText={translate('cancel')} onCancel={() => setNodeEditor(null)} onOk={() => nodeForm.submit()}>
          <Form form={nodeForm} layout="vertical" onFinish={async (values) => {
            const result = nodeEditor === 'new'
              ? await mutate(translate('nodeCreated'), () => request('/api/asset-nodes', jsonRequest('POST', values)))
              : await mutate(translate('nodeUpdated'), () => request(`/api/asset-nodes/${nodeEditor?.node_id}`, jsonRequest('PATCH', values)));
            if (result !== null) setNodeEditor(null);
          }}>
            <Form.Item name="name" label={translate('nodeName')} rules={[{ required: true, message: translate('enterANodeName') }]}><Input /></Form.Item>
            <Form.Item name="parent_id" label={translate('parentNodeLabel')}><Select allowClear options={nodes.filter((node) => node.node_id !== (nodeEditor === 'new' ? undefined : nodeEditor?.node_id)).map((node) => ({ value: node.node_id, label: node.path || node.name }))} /></Form.Item>
          </Form>
        </Modal>
      </Drawer>
    </section>
  );
}
