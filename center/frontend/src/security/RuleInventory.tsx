import { useEffect, useState } from 'react';
import { Alert, Button, Card, Skeleton, Table, Tag, Typography } from 'antd';
import { ArrowRight, Plus } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useLanguage } from '../i18n';
import type { Tier } from '../inspections/FleetCore';
import { inspectionTemplateLabel } from '../inspections/InspectionManagement';
import './security.css';

type Rule = {
  rule_id: string;
  version: number;
  severity: string;
  source_types: string[];
  open_incidents: number;
};
type Group = { template_id: string; applicable: number; scheduled: number; rules: Rule[] };
type InspectionGroup = {
  tier: Tier; version: number; applicable: number; assigned: number; rules: Record<string, string[]>;
};
type Catalog = { templates: Group[]; inspection?: InspectionGroup[] };
type Props = {
  request: <T>(url: string, options?: RequestInit) => Promise<T>;
  loading: boolean;
  onCreate: (templateId: string) => void;
  onOpen: (section: 'assets' | 'collection' | 'incidents' | 'fleet') => void;
};

function HostRules({ groups, onOpen }: { groups: InspectionGroup[]; onOpen: () => void }) {
  const { t } = useTranslation('inspection');
  const [selected, setSelected] = useState<Tier>('fast');
  const current = groups.find(group => group.tier === selected) ?? groups[0];
  const total = new Set(groups.flatMap(group => Object.values(group.rules).flat())).size;
  return <Card>
    <div className="security-head">
      <Typography.Title level={5}>{t('catalog', { n: total })}</Typography.Title>
      <Button onClick={onOpen}>{t('openWorkspace')}<ArrowRight size={15} /></Button>
    </div>
    <p className="baseline-hint">{t('catalogScope')}</p>
    <div className="rule-groups fleet-rule-groups">
      {groups.map(group => <button key={group.tier} aria-pressed={group === current}
        onClick={() => setSelected(group.tier)}>
        <strong>{t('tier_' + group.tier)}</strong>
        <span>{t('cadence_' + group.tier)}</span>
        <span>{t('catalogCount', { enabled: group.assigned, total: group.applicable })}</span>
      </button>)}
    </div>
    <dl className="fleet-rule-list">
      {Object.entries(current.rules).map(([check, rules]) => <div key={check}>
        <dt>{t('check_' + check)} <Typography.Text type="secondary">v{current.version}</Typography.Text></dt>
        <dd>{rules.map(rule => <Tag key={rule} title={rule}>{t('rule_' + rule, { defaultValue: rule })}</Tag>)}</dd>
      </div>)}
    </dl>
  </Card>;
}

export function RuleInventory({ request, loading, onCreate, onOpen }: Props) {
  const { t } = useLanguage();
  const { t: inspect } = useTranslation('inspection');
  const [catalog, setCatalog] = useState<Catalog>();
  const [selected, setSelected] = useState('');
  const [reload, setReload] = useState(0);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (loading) return;
    const controller = new AbortController();
    setCatalog(undefined);
    setFailed(false);
    request<Catalog>('/api/security/rules', { signal: controller.signal, cache: 'no-store' })
      .then((result) => {
        if (controller.signal.aborted) return;
        if (Array.isArray(result?.templates) && result.templates.length) setCatalog(result);
        else setFailed(true);
      })
      .catch(() => { if (!controller.signal.aborted) setFailed(true); });
    return () => controller.abort();
  }, [loading, reload, request]);

  if (failed) return <Alert type="warning" showIcon message={t('ruleOffline')}
    action={<Button onClick={() => setReload(n => n + 1)}>{t('refresh')}</Button>} />;
  if (!catalog || loading) return <Card><Skeleton active /></Card>;
  const { templates: groups, inspection } = catalog;
  const active = groups.find(group => group.template_id === selected) ?? groups[0];
  const total = new Set(groups.flatMap(group => group.rules.map(rule => rule.rule_id))).size;
  return <section className="security-center">
    {!!inspection?.length && <HostRules groups={inspection} onOpen={() => onOpen('fleet')} />}
    <Card>
      <div className="security-head">
        <Typography.Title level={5}>{inspection?.length
          ? inspect('templateRules', { n: total }) : t('ruleInventory', { n: total })}</Typography.Title>
        <Button onClick={() => onOpen('collection')}>{t('manageInspections')}<ArrowRight size={15} /></Button>
      </div>
      <p className="baseline-hint">{t('ruleScope')}</p>
      <div className="rule-groups">
        {groups.map(group => <button key={group.template_id} aria-pressed={group === active}
          onClick={() => setSelected(group.template_id)}>
          <strong>{inspectionTemplateLabel(group.template_id)}</strong>
          <span>{t('ruleCount', { n: group.rules.length })}</span>
          <span>{group.applicable ? t('ruleScheduled', { scheduled: group.scheduled, applicable: group.applicable })
            : t('noRuleAssets')}</span>
        </button>)}
      </div>
    </Card>
    <Card>
      <div className="security-head">
        <Typography.Title level={5}>{inspectionTemplateLabel(active.template_id)}</Typography.Title>
        {!active.applicable ? <Button onClick={() => onOpen('assets')}>{t('setupAdd')}</Button>
          : active.scheduled < active.applicable ? <Button icon={<Plus size={16} />} type="primary"
            onClick={() => onCreate(active.template_id)}>{t('setupConfigure')}</Button>
          : <Button onClick={() => onOpen('incidents')}>{t('nav_incidents')}<ArrowRight size={15} /></Button>}
      </div>
      <Table<Rule> size="small" className="rule-table" rowKey="rule_id" dataSource={active.rules}
        pagination={false} scroll={{ x: 730 }} columns={[
          { title: t('ruleName'), render: (_, rule) =>
            <div className="coverage-asset">{t('rule_' + rule.rule_id, { defaultValue: rule.rule_id })}
              <Typography.Text type="secondary">{rule.rule_id} · v{rule.version}</Typography.Text>
            </div> },
          { title: t('ruleSeverity'), dataIndex: 'severity', render: (value: string) =>
            <Tag color={['critical', 'high'].includes(value) ? 'volcano' : 'gold'}>
              {t('severity_' + value, { defaultValue: value })}
            </Tag> },
          { title: t('ruleEvidence'), render: (_, rule) =>
            rule.source_types.map(source => t('ruleSource_' + source, { defaultValue: source })).join(' · ') },
          { title: t('ruleIncidents'), dataIndex: 'open_incidents', align: 'right' },
        ]} />
    </Card>
  </section>;
}
