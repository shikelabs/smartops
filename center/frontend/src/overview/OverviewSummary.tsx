import { translate } from '../i18n';
import React from 'react';
import { Button, Progress, Space, Typography } from 'antd';

export type MetricTone = 'neutral' | 'primary' | 'success' | 'warning' | 'danger';

type CommandHeroProps = {
  successRate: number;
  focusCount: number;
  assetPercent: number;
  assetTotal: number;
  assetLimit: number;
  onOpenIncidents: () => void;
  onOpenApprovals: () => void;
  onOpenCollection: () => void;
};

type MetricCardProps = {
  title: string;
  value: React.ReactNode;
  suffix?: React.ReactNode;
  hint: React.ReactNode;
  tone?: MetricTone;
  loading?: boolean;
  onClick?: () => void;
};

export function CommandHero({
  successRate,
  focusCount,
  assetPercent,
  assetTotal,
  assetLimit,
  onOpenIncidents,
  onOpenApprovals,
  onOpenCollection,
}: CommandHeroProps) {
  return (
    <section className="ops-hero">
      <div className="ops-hero-main">
        <Typography.Text className="hero-kicker">{translate('wardfinchCenter')}</Typography.Text>
        <Typography.Title level={2}>{translate('operationsDashboard')}</Typography.Title>
        <Typography.Paragraph>
          {translate('trackCollectionDetectionAiAnalysisApprovalExecution')}
        </Typography.Paragraph>
        <Space wrap>
          <Button type="primary" onClick={onOpenIncidents}>{translate('reviewIncidents')}</Button>
          <Button onClick={onOpenApprovals}>{translate('approvals')}</Button>
          <Button onClick={onOpenCollection}>{translate('runCollection')}</Button>
        </Space>
      </div>
      <div className="ops-hero-side">
        <div className="hero-status-row">
          <span>{translate('workflowPerformance')}</span>
          <strong>{successRate}%</strong>
          <small>{translate('executionSuccessRate')}</small>
        </div>
        <div className="hero-status-row">
          <span>{translate('safetyControls')}</span>
          <strong>R1</strong>
          <small>{translate('humanApprovalPlaybookExecution')}</small>
        </div>
        <div className={`hero-status-row ${focusCount > 0 ? 'is-attention' : 'is-calm'}`}>
          <span>{translate('todaySPriorities')}</span>
          <strong>{focusCount}</strong>
          <small>{translate('highRiskPendingApprovalAndFailedActions')}</small>
        </div>
        <div className="hero-status-row">
          <span>{translate('assetQuota')}</span>
          <Progress percent={assetPercent} size="small" showInfo={false} />
          <small>{assetTotal} / {assetLimit || '-'} {translate('assetUnit')}</small>
        </div>
      </div>
    </section>
  );
}

export function MetricCard({ title, value, suffix, hint, tone = 'neutral', loading, onClick }: MetricCardProps) {
  const content = (
    <>
      <span className="metric-label">{title}</span>
      <strong className="metric-value">
        {loading ? translate('loading') : value}
        {suffix ? <small>{suffix}</small> : null}
      </strong>
      <span className="metric-hint">{hint}</span>
    </>
  );
  const className = `metric-card tone-${tone}${onClick ? ' is-clickable' : ''}`;
  if (onClick) {
    return <button type="button" className={`${className} as-button`} onClick={onClick} disabled={loading}>{content}</button>;
  }
  return <div className={className} aria-busy={loading}>{content}</div>;
}
