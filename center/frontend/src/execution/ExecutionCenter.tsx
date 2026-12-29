import { translate } from '../i18n';
import { useEffect, useMemo, useRef, useState, type UIEvent } from 'react';
import { AutoComplete, Button, Form, Input, Tag } from 'antd';
import { Bot, Check, Plus, RefreshCw, Send, UserRound, X } from 'lucide-react';
import type { AssetRow } from '../assets/AssetManagement';
import type { ActionRunRow, ApprovalRow } from '../events/EventApprovalManagement';
import { formatChinaTime } from '../time';

type ApiRequest = <T>(url: string, options?: RequestInit) => Promise<T>;

export type ExecutionTaskRow = {
  execution_task_id: string;
  description: string;
  asset_id?: string | null;
  asset_resolution?: 'input_match' | 'ai_description' | null;
  objective?: string | null;
  details: string[];
  playbook_id?: string | null;
  capability_id?: string | null;
  risk_level?: string | null;
  status: string;
  runtime_status?: string;
  approval_request_id?: string | null;
  agent_session_id?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
  current_phase?: string;
  active_plan_id?: string | null;
  last_event_sequence?: number;
  failure_category?: string | null;
  version?: number;
};

type ExecutionEvent = {
  event_id: string;
  sequence: number;
  event_type: string;
  producer: string;
  payload: Record<string, unknown>;
  created_at?: string | null;
};

type TaskDetail = {
  task: ExecutionTaskRow;
  plan?: { plan_id: string; plan_version: number; steps: Array<{ sequence?: number; summary?: string }>; tool_intents: Array<{ tool_name?: string }> } | null;
  risk?: { suggested_risk: string; effective_risk: string; proposal: { risk_reasons?: string[]; uncertainties?: string[] }; factors: Record<string, string> } | null;
  approval?: ApprovalRow | null;
  grants: Array<{ grant_id: string; allowed_tools: string[]; status: string; expires_at?: string | null }>;
  actions: ActionRunRow[];
};

type CreateValues = { asset_ref?: string; description: string };

type Props = {
  assets: AssetRow[];
  approvals: ApprovalRow[];
  actionRuns: ActionRunRow[];
  role: 'system_admin' | 'operations_user';
  loading: boolean;
  request: ApiRequest;
  onCreated: () => Promise<void>;
};

const statusText = (): Record<string, string> => ({
  planning_queued: translate('awaitingAiPlanning'),
  planning: translate('aiPlanning'),
  planned: translate('planGenerated'),
  waiting_clarification: translate('awaitingInformation'),
  risk_assessing: translate('assessingRisk'),
  auto_authorized: translate('automaticallyAuthorized'),
  authorized: translate('authorized'),
  execution_queued: translate('awaitingExecution'),
  executing: translate('executing'),
  verifying: translate('verifying'),
  completed: translate('completed'),
  blocked: translate('blocked'),
  planning_failed: translate('generationFailed'),
  unsupported: translate('unsupported'),
  pending_approval: translate('pendingApproval'),
  pending: translate('pendingApproval'),
  approved: translate('approved'),
  rejected: translate('rejected'),
  queued: translate('queued'),
  running: translate('executing'),
  success: translate('completed'),
  failed: translate('executionFailed'),
  cancelled: translate('cancelled'),
  partial_failure: translate('partiallyFailed'),
  uncertain: translate('awaitingConfirmation'),
});

const terminalStatuses = new Set([
  'planning_failed',
  'unsupported',
  'rejected',
  'success',
  'failed',
  'cancelled',
  'partial_failure',
  'uncertain',
  'completed',
  'blocked',
]);

const eventText = (): Record<string, string> => ({
  'execution.task.created': translate('taskAccepted'),
  'planning.started': translate('analyzingTaskAndMatchingAssetsAndCapabilities'),
  'planning.completed': translate('executionPlanGenerated'),
  'planning.clarification_requested': translate('moreTaskDetailsRequired'),
  'planning.clarification_received': translate('additionalDetailsReceivedRevisingThePlan'),
  'planning.unsupported': translate('noMatchingControlledActionIsAvailable'),
  'planning.failed': translate('taskPlanningFailed'),
  'risk.started': translate('assessingRiskLabel'),
  'risk.completed': translate('riskAssessmentCompleted'),
  'approval.requested': translate('submittedForHumanApproval'),
  'approval.decided': translate('approvalGranted'),
  'approval.scope_exceeded': translate('theRequestExceedsTheAuthorizedScopeRevising'),
  'execution.authorized': translate('executionScopeAuthorized'),
  'tool.started': translate('codexAgentIsCallingAnApprovedTool'),
  'tool.completed': translate('codexAgentCompletedTheToolCall'),
  'tool.failed': translate('codexAgentToolCallFailed'),
  'execution.started': translate('taskExecutionStarted'),
  'verification.completed': translate('executionVerified'),
  'execution.completed': translate('taskExecutionCompleted'),
  'execution.failed': translate('taskExecutionFailed'),
  'execution.uncertain': translate('anAdministratorMustConfirmTheResult'),
  'execution.blocked': translate('securityPolicyBlockedThisTask'),
  'execution.cancelled': translate('taskCancelled'),
  'execution.reconciled': translate('anAdministratorConfirmedTheUncertainResult'),
});

const executionErrorText = (): Record<string, string> => ({
  codex_runtime_rejected: translate('theCodexRuntimeCouldNotCompleteThe'),
  codex_runtime_unavailable: translate('theCodexRuntimeIsUnavailableNoVerifiable'),
  required_tool_not_called: translate('codexDidNotCallAnApprovedTool'),
  invalid_response: translate('codexReturnedAnInvalidResultNoVerifiable'),
  approval_scope_exceeded: translate('theRequestExceededItsApprovalScopeExecution'),
});

function postBody(body: unknown): RequestInit {
  return { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
}

function statusColor(value: string) {
  if (value === 'success' || value === 'approved' || value === 'completed') return 'green';
  if (value === 'failed' || value === 'planning_failed' || value === 'rejected' || value === 'cancelled' || value === 'blocked') return 'red';
  if (value === 'pending_approval' || value === 'pending' || value === 'partial_failure' || value === 'unsupported' || value === 'uncertain') return 'gold';
  return 'blue';
}

function newIdempotencyKey() {
  const suffix = globalThis.crypto?.randomUUID?.() ?? `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  return `ui-task-${suffix}`;
}

function actionForTask(task: ExecutionTaskRow, actionRuns: ActionRunRow[]) {
  return actionRuns.find((item) => item.approval_request_id === task.approval_request_id);
}

function approvalForTask(task: ExecutionTaskRow, approvals: ApprovalRow[]) {
  return approvals.find((item) => item.approval_request_id === task.approval_request_id);
}

function taskRuntimeStatus(task: ExecutionTaskRow, approvals: ApprovalRow[], actionRuns: ActionRunRow[]) {
  const approval = approvalForTask(task, approvals);
  const action = actionForTask(task, actionRuns);
  return action?.status ?? approval?.status ?? task.status;
}

export function ExecutionCenter({ assets, approvals, actionRuns, role, loading, request, onCreated }: Props) {
  const [form] = Form.useForm<CreateValues>();
  const [tasks, setTasks] = useState<ExecutionTaskRow[]>([]);
  const [approvalRows, setApprovalRows] = useState(approvals);
  const [actionRows, setActionRows] = useState(actionRuns);
  const [detail, setDetail] = useState<TaskDetail | null>(null);
  const [events, setEvents] = useState<ExecutionEvent[]>([]);
  const [selectedTaskId, setSelectedTaskId] = useState<string | null>(null);
  const [taskLoading, setTaskLoading] = useState(true);
  const [generating, setGenerating] = useState(false);
  const [decisionWorking, setDecisionWorking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [idempotencyKey, setIdempotencyKey] = useState(newIdempotencyKey);
  const firstLoad = useRef(true);
  const threadScrollRef = useRef<HTMLDivElement | null>(null);
  const shouldStickToBottom = useRef(true);
  const streamRef = useRef<EventSource | null>(null);

  const loadConversationData = async (silent = false) => {
    if (!silent) setTaskLoading(true);
    try {
      const [taskResponse, approvalResponse, actionResponse] = await Promise.all([
        request<{ items: ExecutionTaskRow[] }>('/api/execution-tasks'),
        request<{ items: ApprovalRow[] }>('/api/approvals'),
        request<{ items: ActionRunRow[] }>('/api/action-runs'),
      ]);
      setTasks(taskResponse.items);
      setApprovalRows(approvalResponse.items);
      setActionRows(actionResponse.items);
      if (firstLoad.current) {
        setSelectedTaskId(taskResponse.items[0]?.execution_task_id ?? null);
        firstLoad.current = false;
      }
      return { tasks: taskResponse.items, approvals: approvalResponse.items, actions: actionResponse.items };
    } catch (reason) {
      if (!silent) setError(reason instanceof Error ? reason.message : translate('couldNotLoadExecutionTasks'));
      return null;
    } finally {
      if (!silent) setTaskLoading(false);
    }
  };

  useEffect(() => {
    void loadConversationData();
  }, []);

  useEffect(() => {
    setApprovalRows(approvals);
  }, [approvals]);

  useEffect(() => {
    setActionRows(actionRuns);
  }, [actionRuns]);

  const selectedTask = useMemo(
    () => tasks.find((task) => task.execution_task_id === selectedTaskId) ?? null,
    [selectedTaskId, tasks],
  );
  const selectedApproval = selectedTask ? approvalForTask(selectedTask, approvalRows) : undefined;
  const selectedAction = selectedTask ? actionForTask(selectedTask, actionRows) : undefined;
  const detailAction = detail?.actions.length ? detail.actions[detail.actions.length - 1] : undefined;
  const selectedStatus = selectedTask ? taskRuntimeStatus(selectedTask, approvalRows, actionRows) : null;

  useEffect(() => {
    shouldStickToBottom.current = true;
    const frame = window.requestAnimationFrame(() => {
      const thread = threadScrollRef.current;
      if (thread) thread.scrollTop = thread.scrollHeight;
    });
    return () => window.cancelAnimationFrame(frame);
  }, [selectedTaskId]);

  useEffect(() => {
    if (!shouldStickToBottom.current) return undefined;
    const frame = window.requestAnimationFrame(() => {
      const thread = threadScrollRef.current;
      thread?.scrollTo({ top: thread.scrollHeight, behavior: 'smooth' });
    });
    return () => window.cancelAnimationFrame(frame);
  }, [detail?.actions.length, detail?.task.version, error, events.length, generating, selectedStatus]);

  const handleThreadScroll = (event: UIEvent<HTMLDivElement>) => {
    const thread = event.currentTarget;
    const distanceFromBottom = thread.scrollHeight - thread.scrollTop - thread.clientHeight;
    shouldStickToBottom.current = distanceFromBottom <= 80;
  };

  useEffect(() => {
    streamRef.current?.close();
    streamRef.current = null;
    setDetail(null);
    setEvents([]);
    if (!selectedTaskId) return;
    let cancelled = false;

    const applyDetail = (next: TaskDetail) => {
      if (cancelled) return;
      setDetail(next);
      setTasks((current) => [next.task, ...current.filter((item) => item.execution_task_id !== next.task.execution_task_id)]);
      if (next.approval) setApprovalRows((current) => [next.approval!, ...current.filter((item) => item.approval_request_id !== next.approval!.approval_request_id)]);
      if (next.actions.length) setActionRows((current) => [...next.actions, ...current.filter((item) => !next.actions.some((nextAction) => nextAction.action_run_id === item.action_run_id))]);
      if (terminalStatuses.has(next.task.status)) {
        streamRef.current?.close();
        streamRef.current = null;
      }
    };

    const connect = async () => {
      try {
        const [nextDetail, eventResponse] = await Promise.all([
          request<TaskDetail>(`/api/execution-tasks/${selectedTaskId}`),
          request<{ items: ExecutionEvent[]; last_sequence: number }>(`/api/execution-tasks/${selectedTaskId}/events?after_sequence=0`),
        ]);
        if (cancelled) return;
        applyDetail(nextDetail);
        setEvents(eventResponse.items);
        if (terminalStatuses.has(nextDetail.task.status)) return;
        const stream = new EventSource(`/api/execution-tasks/${selectedTaskId}/stream?after_sequence=${eventResponse.last_sequence}`);
        streamRef.current = stream;
        stream.addEventListener('execution_event', (raw) => {
          const event = JSON.parse((raw as MessageEvent<string>).data) as ExecutionEvent;
          setEvents((current) => current.some((item) => item.sequence === event.sequence) ? current : [...current, event]);
          void request<TaskDetail>(`/api/execution-tasks/${selectedTaskId}`).then(applyDetail).catch(() => undefined);
        });
        stream.onerror = () => {
          if (cancelled) stream.close();
        };
      } catch (reason) {
        if (!cancelled) setError(reason instanceof Error ? reason.message : translate('couldNotLoadTaskDetails'));
      }
    };
    void connect();
    return () => {
      cancelled = true;
      streamRef.current?.close();
      streamRef.current = null;
    };
  }, [request, selectedTaskId]);

  const startNewConversation = () => {
    form.resetFields();
    setError(null);
    setSelectedTaskId(null);
    setIdempotencyKey(newIdempotencyKey());
  };

  const submitTask = async (values: CreateValues) => {
    setGenerating(true);
    setError(null);
    try {
      if (selectedTask?.status === 'waiting_clarification') {
        await request(`/api/execution-tasks/${selectedTask.execution_task_id}/messages`, postBody({
          asset_ref: values.asset_ref?.trim() || null,
          message: values.description.trim(),
        }));
        form.resetFields();
        return;
      }
      const task = await request<ExecutionTaskRow>('/api/execution-tasks', postBody({
        idempotency_key: idempotencyKey,
        asset_ref: values.asset_ref?.trim() || null,
        description: values.description.trim(),
      }));
      setTasks((current) => [task, ...current.filter((item) => item.execution_task_id !== task.execution_task_id)]);
      setSelectedTaskId(task.execution_task_id);
      setIdempotencyKey(newIdempotencyKey());
      form.resetFields();
      await onCreated();
      await loadConversationData(true);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : translate('couldNotGenerateTheTaskTryAgain'));
      setIdempotencyKey(newIdempotencyKey());
    } finally {
      setGenerating(false);
    }
  };

  const decideApproval = async (action: 'approve' | 'reject') => {
    if (!selectedTask?.approval_request_id) return;
    setDecisionWorking(true);
    setError(null);
    try {
      await request(`/api/approvals/${selectedTask.approval_request_id}/${action}`, postBody({}));
      await loadConversationData(true);
      await onCreated();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : translate('approvalActionFailedTryAgainLater'));
    } finally {
      setDecisionWorking(false);
    }
  };

  const cancelTask = async () => {
    if (!selectedTask) return;
    setDecisionWorking(true);
    try {
      const updated = await request<ExecutionTaskRow>(`/api/execution-tasks/${selectedTask.execution_task_id}/cancel`, postBody({}));
      setTasks((current) => [updated, ...current.filter((item) => item.execution_task_id !== updated.execution_task_id)]);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : translate('couldNotCancelTheTask'));
    } finally {
      setDecisionWorking(false);
    }
  };

  const reconcileAction = async (outcome: 'confirmed_success' | 'confirmed_failed') => {
    const action = detailAction ?? selectedAction;
    if (!action) return;
    setDecisionWorking(true);
    try {
      await request(`/api/action-runs/${action.action_run_id}/reconcile`, postBody({
        outcome,
        note: outcome === 'confirmed_success' ? translate('administratorVerifiedSuccessOnSite') : translate('administratorVerifiedFailureOnSite'),
      }));
      const refreshed = await request<TaskDetail>(`/api/execution-tasks/${selectedTaskId}`);
      setDetail(refreshed);
      setTasks((current) => [refreshed.task, ...current.filter((item) => item.execution_task_id !== refreshed.task.execution_task_id)]);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : translate('couldNotConfirmTheExecutionResult'));
    } finally {
      setDecisionWorking(false);
    }
  };

  const assetOptions = assets.map((asset) => ({
    value: asset.asset_id,
    label: `${asset.hostname}（${asset.ip}）`,
  }));

  return <div className="execution-center execution-chat-shell">
    <aside className="execution-chat-history">
      <div className="execution-history-actions">
        <Button type="primary" block icon={<Plus size={16} />} onClick={startNewConversation}>{translate('newTask')}</Button>
        <Button aria-label={translate('refreshTasks')} icon={<RefreshCw size={16} />} loading={taskLoading || loading} onClick={() => void loadConversationData()} />
      </div>
      <div className="execution-history-label">{translate('taskHistory')}</div>
      <div className="execution-history-list">
        {tasks.map((task) => {
          const runtimeStatus = taskRuntimeStatus(task, approvalRows, actionRows);
          return <button
            type="button"
            key={task.execution_task_id}
            className={`execution-history-item${selectedTaskId === task.execution_task_id ? ' is-active' : ''}`}
            onClick={() => { setSelectedTaskId(task.execution_task_id); setError(null); }}
          >
            <span className="execution-history-title">{task.objective || task.description}</span>
            <span className="execution-history-meta">
              <Tag color={statusColor(runtimeStatus)}>{statusText()[runtimeStatus] ?? runtimeStatus}</Tag>
              <time>{formatChinaTime(task.created_at)}</time>
            </span>
          </button>;
        })}
        {!taskLoading && tasks.length === 0 ? <div className="execution-history-empty">{translate('noTaskHistory')}</div> : null}
      </div>
    </aside>

    <section className="execution-chat-main">
      <div
        ref={threadScrollRef}
        className="execution-chat-thread"
        aria-live="polite"
        onScroll={handleThreadScroll}
      >
        {selectedTask ? <>
          <UserMessage task={selectedTask} />
          <ExecutionTimeline events={events} />
          <AssistantPlan
            task={detail?.task ?? selectedTask}
            approval={detail?.approval ?? selectedApproval}
            action={detailAction ?? selectedAction}
            detail={detail}
            runtimeStatus={selectedStatus ?? selectedTask.status}
            canApprove={role === 'system_admin'}
            decisionWorking={decisionWorking}
            onApprove={() => void decideApproval('approve')}
            onReject={() => void decideApproval('reject')}
          />
          {(detailAction ?? selectedAction) ? <ExecutionResult action={(detailAction ?? selectedAction)!} /> : null}
          {selectedStatus === 'uncertain' && role === 'system_admin' ? <div className="execution-message execution-message-assistant">
            <span className="execution-message-avatar"><Bot size={17} /></span>
            <div className="execution-message-content">
              <span className="execution-message-role">{translate('administratorConfirmation')}</span>
              <p>{translate('theConnectionWasInterruptedAfterDispatchAutomatic')}</p>
              <div className="execution-approval-actions">
                <Button disabled={decisionWorking} onClick={() => void reconcileAction('confirmed_failed')}>{translate('confirmFailure')}</Button>
                <Button type="primary" loading={decisionWorking} onClick={() => void reconcileAction('confirmed_success')}>{translate('confirmSuccess')}</Button>
              </div>
            </div>
          </div> : null}
          {selectedStatus && !terminalStatuses.has(selectedStatus) ? <div className="execution-task-controls">
            <Button danger disabled={decisionWorking} onClick={() => void cancelTask()}>{translate('cancelTask')}</Button>
          </div> : null}
        </> : <div className="execution-chat-empty">
          <span className="execution-empty-mark"><Bot size={28} /></span>
          <strong>{translate('whatOperationsTaskDoYouNeedTo')}</strong>
          <span>{translate('describeTheTaskWardfinchMatchesAssetsAnd')}</span>
        </div>}
        {error ? <div className="execution-message execution-message-assistant execution-message-error">
          <span className="execution-message-avatar"><Bot size={17} /></span>
          <div className="execution-message-content">
            <span className="execution-message-role">{translate('wardfinchCenter')}</span>
            <p>{error}</p>
          </div>
        </div> : null}
        {generating ? <div className="execution-message execution-message-assistant">
          <span className="execution-message-avatar"><Bot size={17} /></span>
          <div className="execution-message-content">
            <span className="execution-message-role">{translate('wardfinchCenter')}</span>
            <div className="execution-thinking"><i /><i /><i /> {translate('analyzingTheTaskAndMatchingCapabilities')}</div>
          </div>
        </div> : null}
        <div />
      </div>

      <Form form={form} className="execution-chat-composer" onFinish={submitTask}>
        <div className="execution-composer-asset">
          <span>{translate('targetAssetsOptional')}</span>
          <Form.Item name="asset_ref" noStyle>
            <AutoComplete
              allowClear
              options={assetOptions}
              filterOption={(input, option) => `${option?.value ?? ''} ${option?.label ?? ''}`.toLowerCase().includes(input.toLowerCase())}
              placeholder={translate('enterANameIpAddressIdOr')}
            />
          </Form.Item>
        </div>
        <Form.Item name="description" noStyle rules={[{ required: true, whitespace: true, message: translate('enterATaskDescription') }]}>
          <Input.TextArea
            aria-label={translate('taskDescription')}
            autoSize={{ minRows: 2, maxRows: 7 }}
            maxLength={2000}
            placeholder={selectedTask?.status === 'waiting_clarification' ? translate('provideMoreDetailsToContinue') : translate('describeWhatYouWantWardfinchToDo')}
            onPressEnter={(event) => {
              if (!event.shiftKey && !generating) {
                event.preventDefault();
                form.submit();
              }
            }}
          />
        </Form.Item>
        <div className="execution-composer-footer">
          <span>{translate('keepPasswordsApiKeysAndTokensOut')}</span>
          <Button
            type="primary"
            shape="circle"
            aria-label={translate('submitTask')}
            title={translate('submitTask')}
            icon={<Send size={17} />}
            loading={generating}
            onClick={() => form.submit()}
          />
        </div>
      </Form>
    </section>
  </div>;
}

function UserMessage({ task }: { task: ExecutionTaskRow }) {
  return <div className="execution-message execution-message-user">
    <span className="execution-message-avatar"><UserRound size={17} /></span>
    <div className="execution-message-content">
      <span className="execution-message-role">{translate('you')}</span>
      <p>{task.description}</p>
      {task.asset_id ? <span className="execution-message-context">{translate('targetAssets')}{task.asset_id}</span> : null}
    </div>
  </div>;
}

type AssistantPlanProps = {
  task: ExecutionTaskRow;
  approval?: ApprovalRow;
  action?: ActionRunRow;
  detail?: TaskDetail | null;
  runtimeStatus: string;
  canApprove: boolean;
  decisionWorking: boolean;
  onApprove: () => void;
  onReject: () => void;
};

function AssistantPlan({ task, approval, action, detail, runtimeStatus, canApprove, decisionWorking, onApprove, onReject }: AssistantPlanProps) {
  const unsupported = task.status === 'unsupported';
  const waitingApproval = runtimeStatus === 'pending' || runtimeStatus === 'pending_approval';
  return <div className="execution-message execution-message-assistant">
    <span className="execution-message-avatar"><Bot size={17} /></span>
    <div className="execution-message-content">
      <div className="execution-message-heading">
        <span className="execution-message-role">{translate('wardfinchCenter')}</span>
        <Tag color={statusColor(runtimeStatus)}>{statusText()[runtimeStatus] ?? runtimeStatus}</Tag>
      </div>
      <h3>{task.objective || (unsupported ? translate('noMatchingControlledActionIsAvailable') : translate('taskPlan'))}</h3>
      {task.details?.length ? <ol className="execution-detail-list">{task.details.map((item, index) => <li key={`${index}-${item}`}>{item}</li>)}</ol> : null}
      <div className="execution-plan-meta">
        <span><small>{translate('targetAssetsLabel')}</small>{task.asset_id || translate('unconfirmed')}</span>
        <span><small>{translate('executionTool')}</small>{task.capability_id || task.playbook_id || translate('none')}</span>
        <span><small>{translate('executionAgent')}</small>Codex Agent</span>
        <span><small>{translate('riskLevelLabel')}</small>{task.risk_level || translate('none')}</span>
      </div>
      {detail?.risk ? <div className="execution-risk-summary">
        <strong>{translate('riskAssessment')}{detail.risk.effective_risk}</strong>
        <span>{translate('aiRecommendation')} {detail.risk.suggested_risk}{translate('policyDecision')} {detail.risk.effective_risk}。</span>
        {detail.risk.proposal.risk_reasons?.length ? <ul>{detail.risk.proposal.risk_reasons.map((reason) => <li key={reason}>{reason}</li>)}</ul> : null}
      </div> : null}
      {detail?.grants?.[0] ? <span className="execution-record-id">{translate('executionAuthorization')}{detail.grants[0].grant_id}（{detail.grants[0].status}）</span> : null}
      {waitingApproval ? <div className="execution-approval-box">
        <div>
          <strong>{translate('waitingForHumanApproval')}</strong>
          <span>{canApprove ? translate('afterConfirmationCodexAgentWillFollowThe') : translate('administratorApprovalIsRequiredBeforeCodexAgent')}</span>
        </div>
        {canApprove ? <div className="execution-approval-actions">
          <Button icon={<X size={15} />} disabled={decisionWorking} onClick={onReject}>{translate('rejectTask')}</Button>
          <Button type="primary" icon={<Check size={15} />} loading={decisionWorking} onClick={onApprove}>{translate('approveAndRun')}</Button>
        </div> : null}
      </div> : null}
      {runtimeStatus === 'approved' && !action ? <p className="execution-progress-copy">{translate('approvedStartingCodexAgent')}</p> : null}
      {(runtimeStatus === 'queued' || runtimeStatus === 'running') ? <p className="execution-progress-copy">{translate('codexAgentIsUsingApprovedToolsIn')}</p> : null}
      {runtimeStatus === 'rejected' ? <p className="execution-stop-copy">{translate('taskRejectedNoActionsWerePerformed')}</p> : null}
      {unsupported ? <p className="execution-stop-copy">{translate('noApprovalRequestWasCreatedAndNo')}</p> : null}
      {approval?.approval_request_id ? <span className="execution-record-id">{translate('approvalRequest')}{approval.approval_request_id}</span> : null}
    </div>
  </div>;
}

function ExecutionTimeline({ events }: { events: ExecutionEvent[] }) {
  if (!events.length) return null;
  return <div className="execution-message execution-message-assistant execution-event-message">
    <span className="execution-message-avatar"><Bot size={17} /></span>
    <div className="execution-message-content">
      <span className="execution-message-role">{translate('executionProgress')}</span>
      <ol className="execution-event-list">{events.map((event) => <li key={event.event_id}>
        <span>{eventText()[event.event_type] ?? event.event_type}</span>
        <time>{formatChinaTime(event.created_at)}</time>
        {typeof event.payload.question === 'string' ? <small>{event.payload.question}</small> : null}
      </li>)}</ol>
    </div>
  </div>;
}

function ExecutionResult({ action }: { action: ActionRunRow }) {
  const checks = action.verification_result?.checks ?? [];
  const success = action.status === 'success';
  const finished = terminalStatuses.has(action.status);
  const filesystems = action.result_summary?.filesystems ?? [];
  const directoryEntries = action.result_summary?.directory_entries ?? [];
  const commandResults = action.result_summary?.command_results ?? [];
  const errorCategory = action.result_summary?.error_category;
  const hasStructuredResult = filesystems.length > 0 || directoryEntries.length > 0 || commandResults.length > 0;
  const resultMessage = action.verification_result?.summary
    || (errorCategory ? executionErrorText()[errorCategory] : undefined)
    || (finished ? translate('noVerificationSummary') : translate('awaitingVerification'));
  return <div className="execution-message execution-message-assistant execution-result-message">
    <span className="execution-message-avatar"><Bot size={17} /></span>
    <div className="execution-message-content">
      <div className="execution-message-heading">
        <span className="execution-message-role">{translate('wardfinchCenter')}</span>
        <Tag color={statusColor(action.status)}>{statusText()[action.status] ?? action.status}</Tag>
      </div>
      <h3>{finished ? (success ? translate('taskExecutionCompleted') : translate('executionFinished')) : translate('executionInProgress')}</h3>
      <div className={`execution-result-summary${success ? ' is-success' : ''}`}>
        <strong>{translate('verificationResult')}</strong>
        <span>{resultMessage}</span>
        <small>{translate('exitCodeLabel')}{action.exit_code ?? '-'}</small>
      </div>
      {checks.length ? <div className="execution-verification-list">{checks.map((check) => <div key={check.name}>
        <Tag color={statusColor(check.status)}>{statusText()[check.status] ?? check.status}</Tag>
        <strong>{check.name}</strong>
        <span>{check.message}</span>
      </div>)}</div> : null}
      {hasStructuredResult ? <strong className="execution-structured-result-title">{translate('structuredResults')}</strong> : null}
      {filesystems.length ? <div className="execution-filesystem-table">
        <strong>{translate('fileSystemUsage')}</strong>
        {filesystems.map((item, index) => <div key={`${item.filesystem ?? 'fs'}-${index}`}>
          <span>{item.mountpoint ?? item.filesystem ?? '-'}</span>
          <span>{item.used ?? '-'} / {item.size ?? '-'}</span>
          <Tag color="blue">{item.use_percent ?? '-'}</Tag>
        </div>)}
      </div> : null}
      {directoryEntries.length ? <div className="execution-filesystem-table">
        <strong>{translate('directoryContents')}</strong>
        {directoryEntries.map((item, index) => <div key={`${item}-${index}`}>
          <span>{item}</span>
        </div>)}
      </div> : null}
      {commandResults.length ? <div className="execution-output-grid">
        {commandResults.map((item, index) => <details open key={`${item.command_hash ?? 'command'}-${index}`}>
          <summary>{translate('toolCall')} {index + 1} {translate('exitCodeSuffix')} {item.exit_code ?? '-'}</summary>
          <pre>{item.stdout || item.stderr || translate('noOutput')}</pre>
          {item.stderr && item.stdout ? <pre>{item.stderr}</pre> : null}
        </details>)}
      </div> : null}
      {errorCategory ? <div className="execution-result-error">
        <strong>{translate('noVerifiableToolOutput')}</strong>
        <span>{executionErrorText()[errorCategory] ?? translate('checkTheRuntimeStatusBeforeResubmittingThis')}</span>
        <small>{translate('errorCategory')}{errorCategory}</small>
      </div> : null}
      {finished && !action.output_redacted ? <div className="execution-output-grid">
        <details open={Boolean(action.stdout)}>
          <summary>{translate('standardOutput')}</summary>
          <pre>{action.stdout || translate('none')}</pre>
        </details>
        {action.stderr ? <details open={!success}>
          <summary>{translate('errorOutput')}</summary>
          <pre>{action.stderr}</pre>
        </details> : null}
      </div> : !finished ? <div className="execution-thinking"><i /><i /><i /> {translate('waitingForLocalResults')}</div> : commandResults.length ? <p className="execution-message-context">{translate('centerRedactedThisOutputLocally')}</p> : <p className="execution-message-context">{translate('theRawOutputWasRedactedLocallyOnly')}</p>}
      <span className="execution-record-id">{translate('executionRecord')}{action.action_run_id}</span>
    </div>
  </div>;
}
