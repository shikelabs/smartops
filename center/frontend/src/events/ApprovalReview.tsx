import { useState } from 'react';
import { Alert, Button, Descriptions, Input, Modal, Space, Tag } from 'antd';
import { translate } from '../i18n';
import { formatChinaTime } from '../time';
import type { ActionRunRow, ApprovalRow } from './EventApprovalManagement';

type ReviewControls = {
  request: <T>(url: string, options?: RequestInit) => Promise<T>;
  runAction: (label: string, action: () => Promise<unknown>) => Promise<unknown>;
  working: boolean;
};

export const playbookText = (): Record<string, string> => ({
  nginx_reload: translate('reloadNginx'),
  nginx_config_test: translate('validateNginxConfiguration'),
  caddy_reload: translate('reloadCaddy'),
  caddy_config_test: translate('validateCaddyConfiguration'),
});

function operationName(row: ApprovalRow) {
  const id = row.capability_id || row.playbook_id || '';
  const key = id.replace(/^(nginx|caddy)\.(reload|config_test)\.v1$/, '$1_$2');
  const names = playbookText();
  return Object.prototype.hasOwnProperty.call(names, key) ? names[key] : id;
}

function targetName(row: ApprovalRow) {
  const host = row.review_target;
  return host ? `${host.hostname} · ${host.ip}:${host.port} · ${host.asset_id}` : translate('unconfirmed');
}

export function ReviewApproval({ row, request, runAction, working }: ReviewControls & { row: ApprovalRow }) {
  // Keep the displayed version even when the background poll replaces the table row.
  const [review, setReview] = useState<ApprovalRow | null>(null);
  const changed = review && (review.review_hash !== row.review_hash || row.status !== 'pending');
  const expired = review && (!review.review_expires_at || !(Date.parse(review.review_expires_at) > Date.now()));
  const decide = async (decision: 'approve' | 'reject') => {
    if (!review?.review_hash || changed || working) return;
    const result = await runAction(decision === 'approve' ? translate('requestApproved') : translate('requestRejected'), () =>
      request(`/api/approvals/${review.approval_request_id}/${decision}`, {
        method: 'POST',
        headers: { 'If-Match': `"${review.review_hash}"` },
      }),
    );
    if (result !== null) setReview(null);
  };
  return <>
    <Button type="primary" size="small" disabled={!row.review_hash || working} onClick={() => setReview(row)}>
      {translate('reviewRequest')}
    </Button>
    <Modal title={translate('reviewRequest')} open={!!review} width={590} maskClosable={false}
      onCancel={() => !working && setReview(null)}
      footer={<Space wrap>
        <Button disabled={working} onClick={() => setReview(null)}>{translate('cancel')}</Button>
        <Button danger disabled={working || !!changed} onClick={() => void decide('reject')}>{translate('reject')}</Button>
        <Button type="primary" loading={working} disabled={!!changed || !!expired || !review?.review_target}
          onClick={() => void decide('approve')}>{translate('approve')}</Button>
      </Space>}>
      {review && <Space direction="vertical" className="full-width">
        <Alert showIcon type={changed || expired ? 'error' : 'warning'}
          message={changed ? translate('reviewChanged') : expired ? translate('approvalExpired') : translate('reviewBeforeDispatch')} />
        <Descriptions bordered column={1} size="small" style={{ overflowWrap: 'anywhere' }}>
          <Descriptions.Item label={translate('executionTool')}>
            <Space size={8} wrap><Tag color="orange">{review.risk_level}</Tag><strong>{operationName(review)}</strong></Space>
          </Descriptions.Item>
          <Descriptions.Item label={translate('targetAssetsLabel')}>{targetName(review)}</Descriptions.Item>
          <Descriptions.Item label={translate('requesterId')}>{review.requested_by_user_id ?? '—'}</Descriptions.Item>
          <Descriptions.Item label={translate('reviewDeadline')}>{formatChinaTime(review.review_expires_at)}</Descriptions.Item>
          <Descriptions.Item label={translate('reviewParameters')}>
            {Object.entries(review.params || {}).map(([key, value]) =>
              <div key={key}><code>{key} = {JSON.stringify(value)}</code></div>)}
          </Descriptions.Item>
          <Descriptions.Item label={translate('reviewEvidence')}>
            {review.incident_id || review.plan_id} {review.evidence_revision ? `· v${review.evidence_revision}` : ''}
          </Descriptions.Item>
        </Descriptions>
        <details className="approval-versions">
          <summary>{translate('reviewTechnicalDetails')}</summary>
          <Descriptions column={1} size="small" style={{ overflowWrap: 'anywhere' }}>
            <Descriptions.Item label={translate('executionTool')}>
              <code>{review.capability_id || review.playbook_id}</code>
            </Descriptions.Item>
            <Descriptions.Item label={translate('reviewPolicy')}>
              <code>{review.policy_version || review.playbook_sha256 || '—'}</code>
            </Descriptions.Item>
            <Descriptions.Item label={translate('reviewVersion')}><code>{review.review_hash}</code></Descriptions.Item>
          </Descriptions>
        </details>
      </Space>}
    </Modal>
  </>;
}

export function uncertainSummary(row: ActionRunRow) {
  return row.verification_result?.execution_confirmed ? translate('postcheckUnconfirmed') : translate('dispatchUnconfirmed');
}

export function ReconcileAction({ row, approval, working, request, runAction }: ReviewControls & {
  row: ActionRunRow;
  approval?: ApprovalRow;
}) {
  const [open, setOpen] = useState(false);
  const [note, setNote] = useState('');
  const close = () => { setNote(''); setOpen(false); };
  const reconcile = async (outcome: 'confirmed_success' | 'confirmed_failed') => {
    if (!note.trim() || working || row.status !== 'uncertain') return;
    const result = await runAction(translate('verificationRecorded'), () =>
      request(`/api/action-runs/${row.action_run_id}/reconcile`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ outcome, note: note.trim() }),
      }),
    );
    if (result !== null) close();
  };
  return <>
    <Button size="small" disabled={working} onClick={() => setOpen(true)}>{translate('verifyOnSite')}</Button>
    <Modal title={translate('verifyOnSite')} open={open} maskClosable={false} onCancel={() => !working && close()}
      footer={<Space wrap>
        <Button disabled={working} onClick={close}>{translate('cancel')}</Button>
        <Button danger disabled={working || !note.trim()} onClick={() => void reconcile('confirmed_failed')}>{translate('confirmFailure')}</Button>
        <Button type="primary" loading={working} disabled={!note.trim()} onClick={() => void reconcile('confirmed_success')}>{translate('confirmSuccess')}</Button>
      </Space>}>
      <Space direction="vertical" className="full-width">
        <Alert type="warning" showIcon message={uncertainSummary(row)} description={translate('verifyNoReplay')} />
        <strong>{row.action_run_id}</strong>
        {approval && <span>{approval.capability_id || approval.playbook_id} · {targetName(approval)}</span>}
        <label htmlFor={`note-${row.action_run_id}`}>{translate('verificationNote')}</label>
        <Input.TextArea id={`note-${row.action_run_id}`} maxLength={500} rows={3} value={note}
          onChange={(event) => setNote(event.target.value)} />
      </Space>
    </Modal>
  </>;
}
