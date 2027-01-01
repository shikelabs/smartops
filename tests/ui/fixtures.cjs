const fs = require('fs');
const path = require('path');
const assert = require('node:assert/strict');
// Use synthetic API records only. No Center, Cloud, SSH or Docker service is contacted.
const root = path.resolve(__dirname, '../..');
async function mockServices(page, service, options = {}) {
  const now = '2026-12-28T14:36:44Z';
  const review = {
    finding: 'privilege_change_after_login',
    window_minutes: 30,
    missing_time: 1,
    timeline: ['failure', 'success', 'privilege_change'].map((kind, i) => ({
      kind,
      evidence_id:
        'evt_' +
        require('node:crypto')
          .createHash('sha256')
          .update('fixture-' + i)
          .digest('hex')
          .slice(0, 60),
      occurred_at: now.replace('36', String(31 + i)),
    })),
  };
  const risk = { state: 'confirmed', evidence_revision: 2, version: 1, cause: null, expires_at: null };
  const reviewer = {
    reviewed_at: now,
    actor_id: 2,
    asset_id: 'gateway-01',
    rule_id: 'ssh_failed_password',
    rule_version: 1,
    verification_run_id: null,
  };
  const history = [{ ...reviewer, ...risk, reason: 'evidence_checked' }];
  const incident = {
    latest_analysis: {
      analysis_id: 'reviewed', created_at: now, approval_required: false, severity: 'high',
      summary: 'Account ownership is still unclear', confidence: 0.65,
      possible_causes: [{
        summary: 'An account was used outside its normal window',
        supporting_evidence_ids: ['evt_a'], counter_evidence_ids: ['evt_b'],
        alternative_explanation: 'Approved on-call work',
      }],
      evidence: [{ evidence_id: 'evt_a', summary: 'Unusual time' },
        { evidence_id: 'evt_b', summary: 'Recognized device' }],
      evidence_gaps: ['Confirm the duty roster'],
      investigation_metrics: { session_model_calls: 2, round: 1, latency_ms: 817, total_tokens: 102 },
      suggested_actions: [], recommended_playbooks: [],
    },
    risk_review: risk,
    incident_id: 'inc_ssh_failed_password_gateway-01',
    title: 'SSH 密码登录失败',
    asset_ids: ['gateway-01'],
    status: 'open',
    severity: 'high',
    evidence: { rule_id: 'ssh_failed_password' },
    login_investigation: review,
    evidence_revision: 2,
  };
  const brief = {
    as_of: now,
    file_integrity: { assigned: 5, changed: 1, awaiting_review: 1, incomplete: 2 },
    tcp_listeners: { assigned: 5, changed: 2, wildcard_increase: 1, incomplete: 1 },
    license_status: 'active',
    coverage: {
      assets: 12,
      scheduled: 11,
      jobs: 4,
      completed: 3,
      incomplete: 1,
      overdue: 0,
      waiting: 0,
      running: 0,
      next_at: '2026-12-28T15:00:00Z',
    },
    identity_security: {
      recent_assets: 3, open_incidents: 1, window_minutes: 30, continuity_warnings: 1,
      applicable: 6, incomplete: 1, stale: 1, unassigned: 1, not_applicable: 6,
    },
    priority: {
      incident_id: incident.incident_id,
      evidence_revision: incident.evidence_revision,
      login_finding: review.finding,
      title: incident.title,
      rule_id: incident.evidence.rule_id,
      severity: 'high',
      asset_count: 1,
      updated_at: now,
      evidence_count: 3,
      analysis: null,
    },
    open_incidents: 1,
    urgent_incidents: 1,
    investigations: {
      active: 1, observing: 1, blocked: 0,
      focus: { incident_id: incident.incident_id, evidence_revision: incident.evidence_revision },
    },
    pending_approvals: 1,
    uncertain_actions: 0,
    last_im_delivery: null,
    activity: [
      { status: 'success', at: '2026-12-28T14:35:00Z', successful: 3, total: 3 },
      { status: 'partial_failure', at: '2026-12-28T14:15:00Z', successful: 2, total: 3 },
    ],
  };
  const dashboard = {
    license: { status: 'active', max_assets: 150 },
    asset_summary: { total: 12, by_type: {}, by_health: {} },
    incident_summary: { total: 1, open: 1, by_severity: { high: 1 }, by_status: { open: 1 } },
    approval_summary: { pending: 0, total: 0, by_status: {} },
    action_summary: { total: 0, failed: 0, success_rate: 0, success: 0 },
    collection_summary: { total_runs: 1, success_runs: 1, failed_runs: 0, health_percent: 100 },
    loop_summary: {
      collection_runs: 1,
      detected_incidents: 1,
      ai_analyses: 0,
      pending_approvals: 0,
      executed_actions: 0,
      verified_actions: 0,
      audit_events: 0,
    },
    recent_items: [],
  };
  const cloud = {
    license_count: 0,
    installation_count: 0,
    active_installation_count: 0,
    heartbeat_count: 0,
    license_summary: { total: 0, by_status: {}, total_asset_limit: 0 },
    installation_summary: { total: 0, active: 0, by_version: {}, by_license_status: {} },
    heartbeat_summary: { total: 0, active: 0, late: 0, by_status: {} },
    asset_usage_summary: { used_assets: 0, max_assets: 0, usage_percent: 0 },
    recent_audit_items: [],
  };
  const report = {
    report_id: 'report_001',
    week_start: '2026-12-14',
    stats: { problems_found: 1, problems_handled: 0, manual_operations_count: 0 },
    content_markdown: '中文报告',
  };
  let user,
    errors = [],
    requests = [];
  const channel = {
    channel_id: 'im_1',
    locale: 'zh-CN',
    channel_type: 'feishu',
    has_signing_secret: true,
    enabled: true,
  };
  const channels = [
    channel,
    { ...channel, channel_id: 'im_3', channel_type: 'dingtalk', locale: 'zh-CN' },
    { ...channel, channel_id: 'im_4', channel_type: 'wecom', locale: 'zh-CN', has_signing_secret: false, enabled: false },
  ];
  let policy = {
    recipient_groups: { Ops: ['ops@example.test'] },
    event_groups: { weekly_report: ['Ops'] },
    enabled_events: { weekly_report: true },
    event_locales: { weekly_report: 'en-US' },
  };
  const coverageAssets = [
    'gateway-01',
    'gateway-02',
    'worker-01',
    'worker-02',
    'worker-03',
    'build-01',
    'api-01',
    'api-02',
  ].map((asset_id, i) => ({
    asset_id,
    incident_id: i === 0 ? incident.incident_id : null,
    continuity: ['overlap', 'gap', 'unchanged'][i] || 'unknown',
    new_records: i === 0 ? 3 : i === 2 ? 0 : null,
    last_observed_at: i <= 2 ? now : i === 4 ? '2026-12-28T11:22:00Z' : null,
    status: ['recent', 'recent', 'recent', 'incomplete', 'stale', 'unassigned', 'not_applicable', 'not_applicable'][
      i
    ],
    reason: ['observed', 'observed', 'observed', 'missing_time', 'expired', 'no_job', 'other_type', 'other_type'][
      i
    ],
  }));
  const coverage = {
    as_of: now,
    identity: {
      window_minutes: 30,
      open_incidents: 1,
      coverage_percent: 50,
      continuity_warnings: 1,
      applicable: 6,
      counts: { recent: 3, incomplete: 1, stale: 1, unassigned: 1, not_applicable: 2 },
      assets: coverageAssets,
    },
  };
  const hosts = coverageAssets.map((row, i) => ({
    asset_id: row.asset_id,
    hostname: row.asset_id,
    ip: '192.0.2.' + (10 + i),
    asset_type: i > 5 ? 'nginx' : 'host_linux',
    os_type: 'linux',
    tags: [],
    health_status: 'unknown',
    ssh_port: 22,
  }));
  const baseline = {
    as_of: now,
    window_hours: 24,
    files: ['/etc/hosts', '/etc/ssh/sshd_config'],
    assets: hosts.slice(0, 6).map(({ asset_id }, i) => ({
      asset_id,
      status: ['drift', 'candidate', 'matched', 'incomplete', 'stale', 'unassigned'][i],
      run_id: i < 5 ? 'run_000' + i : null,
      version: [2, 0, 1, 0, 1, 0][i],
      review_id: i < 3 ? 'a'.repeat(64) : null,
      previous_version: i === 0 ? 1 : null,
      observed_at: i <= 2 ? now : i === 4 ? '2026-12-26T13:51:00Z' : null,
      approved_at: [0, 2, 4].includes(i) ? '2026-12-21T02:22:11Z' : null,
      changed_files: i === 0 ? ['/etc/ssh/sshd_config'] : [],
    })),
  };
  page.setDefaultTimeout(10000);
  page.on('pageerror', (err) => errors.push(err.message));
  await page.route('**/*', async (route) => {
    const req = route.request(),
      url = new URL(req.url()),
      pn = url.pathname;
    if (url.host !== 'wardfinch.test') {
      errors.push('external request blocked');
      return route.abort();
    }
    if (!pn.startsWith('/api/')) {
      const f = path.resolve(root, service + '/frontend/dist', pn === '/' ? 'index.html' : pn.slice(1));
      if (!f.startsWith(path.resolve(root, service + '/frontend/dist') + path.sep) || !fs.existsSync(f))
        return route.fulfill({ status: 404, body: '' });
      return route.fulfill({ path: f });
    }
    requests.push(req.method() + ' ' + pn + url.search);
    if (pn === '/api/auth/login')
      user = { username: 'fixture', role: service === 'cloud' ? 'cloud_admin' : 'system_admin' };
    if (pn === '/api/auth/me' && !user) return route.fulfill({ status: 401, json: { detail: 'Login required' } });
    if (pn.startsWith('/api/im/direct-') || pn === '/api/im/commands' || pn.startsWith('/api/internal/im/')) {
      errors.push('Retired direct messaging request');
      return route.abort();
    }
    if (req.method() === 'GET' && /^\/api\/im\/channels\/im_\d+\/deliveries$/.test(pn)) {
      const items = [
        ['recovery', 'delivered', 1, null],
        ['approval', 'superseded', 1, 'superseded'],
        ['severity_upgrade', 'pending', 0, 'queue_unavailable'],
        ['new', 'failed', 4, 'provider_error'],
      ].map(([kind, status, attempts, error]) => ({
        kind, status, attempts, error, created_at: now, updated_at: now, locale: 'en-US',
      }));
      return route.fulfill({ json: { items: pn.includes('im_1') ? items : [] } });
    }
    if (req.method() === 'POST' && pn === '/api/im/channels') {
      const fields = req.postDataJSON();
      assert.deepEqual(Object.keys(fields).sort(), ['channel_type', 'enabled', 'locale', 'telegram_bot_token', 'telegram_chat_id']);
      assert.equal(fields.channel_type, 'telegram');
      assert.equal(fields.telegram_chat_id, '-100000123');
      const created = { channel_id: 'im_2', channel_type: 'telegram', locale: fields.locale, enabled: true, has_signing_secret: false };
      channels.splice(1, 0, created);
      return route.fulfill({ status: 201, json: created });
    }
    if (req.method() === 'POST' && pn === '/api/im/channels/im_2/test') {
      assert.equal(channels[1].enabled, true);
      return route.fulfill({ json: { status: 'sent' } });
    }
    if (req.method() === 'PUT' && pn === '/api/im/channels/im_2/enabled') {
      const { enabled } = req.postDataJSON();
      assert.equal(typeof enabled, 'boolean');
      channels[1].enabled = enabled;
      return route.fulfill({ json: channels[1] });
    }
    if (req.method() === 'PUT' && pn === '/api/im/channels/im_1/locale') {
      assert.deepEqual(req.postDataJSON(), { locale: 'en-US' });
      channel.locale = 'en-US';
      return route.fulfill({ json: channel });
    }
    if (req.method() === 'PUT' && pn === '/api/notification-policies') {
      policy = req.postDataJSON();
      assert.equal(policy.event_locales.weekly_report, 'zh-CN');
      return route.fulfill({ json: policy });
    }
    if (pn === '/api/incidents/' + incident.incident_id + '/analyze' && req.method() === 'POST') {
      assert.deepEqual(req.postDataJSON(), { data_policy: 'strict' });
      delete incident.latest_analysis;
      incident.diagnosis = {
        state: 'budget_exhausted',
        model_calls: 4,
        max_model_calls: 4,
        followup_round: 2,
        max_followup_rounds: 2,
      };
      return route.fulfill({
        json: {
          status: 'queued',
          summary: '后台分析中',
          approval_required: false,
          recommended_playbooks: [],
          created_at: '2026-12-28T10:30:00Z',
        },
      });
    }
    if (pn === '/api/incidents/' + incident.incident_id + '/investigation/export') {
      if (review.stale) return route.fulfill({ status: 409, json: { detail: 'investigation_evidence_changed' } });
      return route.fulfill({
        contentType: 'text/html; charset=utf-8',
        headers: { 'Content-Disposition': 'attachment; filename="wardfinch-sign-in-r2-both.html"' },
        body: '<!doctype html><title>WardFinch</title><p>Sign-in investigation</p>',
      });
    }
    if (pn === '/api/incidents/' + incident.incident_id + '/risk-reviews') {
      if (req.method() === 'POST') {
        assert.equal(user.role, 'system_admin');
        assert.deepEqual(req.postDataJSON(), {
          state: 'waived',
          evidence_revision: 2,
          expected_version: 1,
          reason: 'temporary_control',
          duration_days: 7,
        });
        Object.assign(risk, { state: 'waived', expires_at: '2027-01-04T14:36:44Z', version: 2 });
        history.unshift({ ...reviewer, ...risk, reason: 'temporary_control' });
        return route.fulfill({ status: 201, json: history[0] });
      }
      const reasons =
        risk.state === 'confirmed'
          ? { pending_remediation: 'work_planned', waived: 'temporary_control' }
          : { investigating: 'reassess' };
      return route.fulfill({
        json: { ...risk, reasons, history, verification_run_id: null, next_states: Object.keys(reasons) },
      });
    }
    if (pn === '/api/security/baselines/gateway-01' && req.method() === 'POST') {
      const body = req.postDataJSON();
      assert.deepEqual(Object.keys(body).sort(), ['action', 'expected_version', 'review_id']);
      assert.equal(body.expected_version, baseline.assets[0].version);
      assert.equal(body.review_id, baseline.assets[0].review_id);
      const row = baseline.assets[0];
      row.version++;
      row.review_id = 'b'.repeat(64);
      row.status = body.action === 'publish' ? 'matched' : 'drift';
      row.changed_files = body.action === 'publish' ? [] : ['/etc/ssh/sshd_config'];
      return route.fulfill({
        status: 201,
        json: { asset_id: 'gateway-01', version: row.version, action: body.action },
      });
    }
    const fixtures = {
      '/api/agent/runtime/status': {
        requested_mode: 'active',
        approved_stage: 'diagnosis',
        runtime_mode: 'diagnosis',
        diagnosis_locale: 'en-US',
        eligible_handlers: [
          'supervisor',
          'observation',
          'detection',
          'diagnosis',
          'approval',
          'execution_verification',
          'interaction',
        ],
        action_stage: false,
        max_model_calls: 4,
        max_followup_rounds: 2,
        enabled: true,
        task_counts: { queued: 2, running: 1, failed: 1 },
      },
      '/api/ai/config': {
        provider: 'smartops_managed',
        configured: true,
        message: '旧版消息',
        provider_label: '中文',
      },
      '/api/security/rules': {
        inspection: options.inspection,
        templates: [
          {
            template_id: 'linux_basic_collect',
            applicable: 6,
            scheduled: 5,
            rules: [
              {
                rule_id: 'ssh_failed_password',
                version: 1,
                severity: 'medium',
                source_types: ['auth_log'],
                open_incidents: 1,
              },
              {
                rule_id: 'disk_usage_high',
                version: 1,
                severity: 'medium',
                source_types: ['host_status'],
                open_incidents: 0,
              },
            ],
          },
          {
            template_id: 'nginx_basic_collect',
            applicable: 2,
            scheduled: 1,
            rules: [
              {
                rule_id: 'nginx_5xx_detected',
                version: 1,
                severity: 'high',
                source_types: ['nginx_access_5xx'],
                open_incidents: 0,
              },
              {
                rule_id: 'nginx_upstream_timeout',
                version: 1,
                severity: 'high',
                source_types: ['nginx_error_log'],
                open_incidents: 0,
              },
              {
                rule_id: 'nginx_service_inactive',
                version: 1,
                severity: 'high',
                source_types: ['nginx_service_status'],
                open_incidents: 0,
              },
              {
                rule_id: 'nginx_config_invalid',
                version: 1,
                severity: 'high',
                source_types: ['nginx_config_status'],
                open_incidents: 0,
              },
            ],
          },
          {
            template_id: 'caddy_basic_collect',
            applicable: 0,
            scheduled: 0,
            rules: [
              {
                rule_id: 'caddy_5xx_detected',
                version: 1,
                severity: 'high',
                source_types: ['caddy_access_5xx'],
                open_incidents: 0,
              },
              {
                rule_id: 'caddy_upstream_error',
                version: 1,
                severity: 'high',
                source_types: ['caddy_error_log', 'caddy_journal'],
                open_incidents: 0,
              },
              {
                rule_id: 'caddy_tls_certificate_error',
                version: 1,
                severity: 'medium',
                source_types: ['caddy_error_log', 'caddy_journal'],
                open_incidents: 0,
              },
              {
                rule_id: 'caddy_service_inactive',
                version: 1,
                severity: 'high',
                source_types: ['caddy_service_status'],
                open_incidents: 0,
              },
              {
                rule_id: 'caddy_config_invalid',
                version: 1,
                severity: 'high',
                source_types: ['caddy_config_status'],
                open_incidents: 0,
              },
            ],
          },
        ],
      },
      '/api/security/coverage': coverage,
      '/api/security/baselines': baseline,
      '/api/security/listeners': {
        as_of: now,
        window_hours: 24,
        assets: [
          ['gateway-01', 'wildcard_increase', [4, 1, 1], [4, 1, 2]],
          ['gateway-02', 'changed', [2, 4, 0], [3, 3, 0]],
          ['worker-01', 'unchanged', [6, 1, 0], [6, 1, 0]],
          ['worker-02', 'initial', null, [2, 1, 0]],
          ['worker-03', 'incomplete', null, null],
          ['build-01', 'unassigned', null, null],
        ].map(([asset_id, status, before, after]) => ({
          asset_id,
          status,
          previous_at: before && '2026-12-28T14:21:00Z',
          observed_at: after && now,
          previous: before && { loopback: before[0], specific: before[1], wildcard: before[2] },
          current: after && { loopback: after[0], specific: after[1], wildcard: after[2] },
        })),
      },
      '/api/collection/templates': {
        items: [
          { id: 'linux_basic_collect', target_asset_types: ['host_linux'], commands: [] },
          { id: 'nginx_basic_collect', target_asset_types: ['nginx'], commands: [] },
          { id: 'caddy_basic_collect', target_asset_types: ['caddy'], commands: [] },
          { id: 'linux_file_integrity', target_asset_types: ['host_linux'], commands: [] },
          { id: 'linux_tcp_listeners', target_asset_types: ['host_linux'], commands: [] },
        ],
      },
      '/api/assets': { items: hosts },
      '/api/im/channels': { items: channels },
      '/api/notification-policies': policy,
      '/api/notification-channels/smtp': {
        host: 'smtp.example.test',
        port: 587,
        sender: 'ops@example.test',
        enabled: true,
      },
      '/api/auth/me': user,
      '/api/auth/login': user,
      '/api/dashboard/brief': brief,
      '/api/dashboard': dashboard,
      '/api/cloud/dashboard': cloud,
      '/api/incidents': { items: [incident] },
      ['/api/incidents/' + incident.incident_id]: {
        ...incident,
        login_investigation: {
          ...review,
          same_source_assets: 3,
          correlation: {
            evaluated: 3, skipped: 0,
            files: {
              supporting: 1, counter: 1, unknown: 1, gaps: { unassigned: 1 },
              citations: [
                { relation: 'supporting', observed_at: now, evidence_ids: ['evt_' + '1'.repeat(60), 'evt_' + '2'.repeat(60)] },
                { relation: 'counter', observed_at: now, evidence_ids: ['evt_' + '5'.repeat(60), 'evt_' + '6'.repeat(60)] },
              ],
            },
            listeners: {
              supporting: 0, counter: 1, unknown: 2, gaps: { incomplete: 1, outside_window: 1 },
              citations: [{ relation: 'counter', observed_at: now, evidence_ids: ['evt_' + '3'.repeat(60), 'evt_' + '4'.repeat(60)] }],
            },
          },
        },
      },
      '/api/reports/weekly': { items: [report] },
      '/api/reports/weekly/report_001': {
        ...report,
        content_markdown: url.search.includes('en-US') ? 'English report' : report.content_markdown,
      },
    };
    await route.fulfill({ json: fixtures[pn] || { items: [] } });
  });
  return {
    now,
    brief,
    dashboard,
    review,
    baseline,
    channel,
    errors,
    requests,
    get policy() {
      return policy;
    },
    get user() {
      return user;
    },
  };
}
module.exports = { mockServices };
