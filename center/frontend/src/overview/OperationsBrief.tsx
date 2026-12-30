import { useEffect, useState } from 'react';
import {
  Activity, ArrowRight, Bell, CalendarClock, CheckCircle2, ChevronDown, CircleAlert,
  Clock3, LayoutGrid, LogOut, Network, RefreshCcw, ShieldCheck,
} from 'lucide-react';
import { LanguageSwitch, useLanguage } from '../i18n';
import { formatChinaTime } from '../time';
import './operations-brief.css';

type Destination = 'fleet' | 'security' | 'baselines' | 'listeners' | 'overview' | 'assets' | 'collection' | 'incidents' | 'approvals' | 'notifications' | 'license' | 'im';
export type BriefIncident = { id: string; revision: number };
type Props = {
  username: string;
  admin: boolean;
  request: <T>(url: string, options?: RequestInit) => Promise<T>;
  onOpen: (section: Destination, incident?: BriefIncident) => void;
  onLogout: () => Promise<void>;
};

type Inspection = { status: string; at: string; successful: number; total: number };
type Brief = {
  inspections?: { applicable: number; assigned: number; complete: number; active_high: number; affected: number; updates: string };
  as_of: string;
  license_status: string;
  coverage: {
    assets: number;
    scheduled: number;
    jobs: number;
    completed: number;
    incomplete: number;
    overdue: number;
    waiting: number;
    running: number;
    next_at: string | null;
  };
  tcp_listeners?: { assigned: number; changed: number; wildcard_increase: number; incomplete: number };
  file_integrity?: { assigned: number; changed: number; awaiting_review: number; incomplete: number };
  identity_security?: {
    continuity_warnings?: number; recent_assets: number; open_incidents: number; window_minutes: number;
    applicable?: number; incomplete?: number; stale?: number; unassigned?: number; not_applicable?: number;
  };
  priority: { incident_id?: string; evidence_revision?: number; login_finding?: 'failure_only' | 'login_after_failure' | 'privilege_change_after_login'; rule_id?: string; title: string; severity: string; asset_count: number; updated_at: string; evidence_count: number; analysis: string | null } | null;
  open_incidents: number;
  urgent_incidents?: number;
  investigations?: {
    active: number; observing: number; blocked: number;
    focus: { incident_id: string; evidence_revision: number } | null;
  };
  pending_approvals: number;
  uncertain_actions: number;
  last_im_delivery: string | null;
  last_manual?: Inspection | null;
  activity: Inspection[];
};

function currentSchedule(data: Brief) {
  const c = data.coverage;
  return c.assets > 0 && c.scheduled === c.assets && c.jobs > 0 && c.completed === c.jobs
    && !c.incomplete && !c.overdue && !c.running && !c.waiting && !!c.next_at
    && Date.parse(c.next_at) > Date.parse(data.as_of);
}

function identityHasGaps(security: Brief['identity_security']) {
  return !security || !security.applicable || security.applicable !== security.recent_assets
    || security.incomplete !== 0 || security.stale !== 0 || security.unassigned !== 0
    || security.continuity_warnings !== 0;
}

function headline(data: Brief, admin: boolean, t: ReturnType<typeof useLanguage>['t']) {
  const c = data.coverage;
  if (data.uncertain_actions) return t('reviewOutcome');
  if (data.urgent_incidents || (data.priority && ['critical', 'high'].includes(data.priority.severity))) return t('urgentRisk');
  if (data.file_integrity?.changed) return t('fileReviewDue', { n: data.file_integrity.changed });
  if (data.tcp_listeners?.changed) return t('listenerAttention', { n: data.tcp_listeners.changed });
  if (data.pending_approvals && admin) return t('briefReviewChanges', { n: data.pending_approvals });
  if (c.overdue || c.incomplete) return t('incomplete');
  if (data.open_incidents) return t('attention', { n: data.open_incidents });
  if (data.pending_approvals) return t('waitingApproval');
  if (data.license_status !== 'active') return t('checkLicense');
  if (data.file_integrity?.awaiting_review || data.file_integrity?.incomplete) return t('fileCheckDue');
  if (data.tcp_listeners?.incomplete) return t('listenerFollowup');
  if (!c.assets) return t('welcome');
  if (c.scheduled < c.assets) return t('unscheduled', { n: c.assets - c.scheduled });
  if (!currentSchedule(data)) return t('pendingResults');
  const security = data.identity_security;
  if (security?.applicable === 0) return t('briefOtherScope');
  if (!security?.applicable || identityHasGaps(security)) return t('briefSecurityGap');
  if (!data.file_integrity || !data.tcp_listeners || data.file_integrity.assigned < security.applicable
      || data.tcp_listeners.assigned < security.applicable) return t('briefMissingChecks');
  return t('clear');
}

function CurrentWork({ data, admin, onOpen }: Pick<Props, 'admin' | 'onOpen'> & { data: Brief }) {
  const { t } = useLanguage();
  const work = data.investigations;
  const focus = work?.focus;
  const investigation = focus ? { id: focus.incident_id, revision: focus.evidence_revision } : undefined;
  const progress = [
    work?.observing ? t('briefCollecting', { n: work.observing }) : '',
    work?.blocked ? t('briefBlocked', { n: work.blocked }) : '',
  ].filter(Boolean).join(' · ');
  return <nav className="brief-work" aria-label={t('briefWork')}>
    <button onClick={() => onOpen('incidents')}>
      <strong className={data.urgent_incidents ? 'urgent' : ''}>{data.urgent_incidents ?? '—'}</strong>
      <span>{t('briefHigh')}<small>{t('briefOpen', { n: data.open_incidents })}</small></span>
      <ArrowRight />
    </button>
    <button onClick={() => onOpen('incidents', investigation)}>
      <strong>{work?.active ?? '—'}</strong>
      <span>{t('briefInvestigating')}<small className={work?.blocked ? 'attention' : ''}>
        {progress || t(work ? 'progress' : 'unknown')}
      </small></span>
      <ArrowRight />
    </button>
    <button onClick={() => onOpen('approvals')}>
      <strong className={data.pending_approvals ? 'attention' : ''}>{data.pending_approvals}</strong>
      <span>{t('briefApprovals')}<small>
        {t(!data.pending_approvals ? 'briefNoPending' : admin ? 'review' : 'progress')}
      </small></span>
      <ArrowRight />
    </button>
  </nav>;
}

function FirstInspection({ data, onOpen }: Pick<Props, 'onOpen'> & { data: Brief }) {
  const { t } = useLanguage();
  const steps = [
    { title: t('setupLicense'), hint: t('setupLicenseHint'), action: t('setupAccess'), section: 'license' },
    { title: t('setupHost'), hint: t('setupHostHint'), action: t('setupAdd'), section: 'assets' },
    { title: t('setupJob'), hint: t('setupJobHint'), action: t('setupConfigure'), section: 'collection' },
  ] as const;
  const index = data.license_status !== 'active' ? 0 : data.coverage.assets ? 2 : 1;
  const next = steps[index];
  return <section className="brief-setup" aria-labelledby="setup-heading">
    <span>{t('setupStep', { n: index + 1 })}</span>
    <div className="setup-progress" aria-hidden="true">
      {steps.map((step, i) => <span key={step.section} className={i <= index ? 'started' : ''} />)}
    </div>
    <h2 id="setup-heading">{next.title}</h2>
    <p>{next.hint}</p>
    <button className="brief-primary" onClick={() => onOpen(next.section)}>{next.action}<ArrowRight /></button>
  </section>;
}

function Report({ data, admin, onOpen }: Pick<Props, 'admin' | 'onOpen'> & { data: Brief }) {
  const { t } = useLanguage();
  const { priority, coverage: c, identity_security: security } = data;
  const selected = priority?.incident_id && priority.evidence_revision
    ? { id: priority.incident_id, revision: priority.evidence_revision } : undefined;
  const investigation = data.investigations;
  const investigating = Boolean(investigation?.active && !investigation.blocked && selected &&
    selected.id === investigation.focus?.incident_id && selected.revision === investigation.focus?.evidence_revision);
  const files = data.file_integrity;
  const fileReview = files && (files.changed || files.awaiting_review || files.incomplete);
  const manual = data.last_manual;
  const listeners = data.tcp_listeners;
  const listenerReview = listeners && (listeners.changed || listeners.incomplete);
  const onboarding = !fileReview && !listenerReview && (!c.assets || (!c.jobs && !manual)) && !data.pending_approvals && !data.uncertain_actions && !data.open_incidents;
  const gaps = [
    c.incomplete ? t('incompleteCount', { n: c.incomplete }) : '',
    c.overdue ? t('overdueCount', { n: c.overdue }) : '',
  ].filter(Boolean);
  const inProgress = [
    c.waiting ? t('waitingCount', { n: c.waiting }) : '',
    c.running ? t('runningCount', { n: c.running }) : '',
  ].filter(Boolean);
  const uncovered = c.assets - c.scheduled;
  const activity = data.activity.map(run => ({
    at: run.at,
    icon: run.status === 'success' ? <CheckCircle2 /> : ['running', 'queued'].includes(run.status) ? <Clock3 /> : <CircleAlert />,
    label: [t('inspections'), t('run_' + run.status, { defaultValue: t('unknown') }),
      run.total && run.status !== 'missing_logs' ? t('completed', { success: run.successful, total: run.total }) : '',
    ].filter(Boolean).join(' · '),
  }));
  if (data.last_im_delivery) {
    activity.push({ at: data.last_im_delivery, icon: <Bell />, label: t('delivered') });
  }
  activity.sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
  return <>
    <section className="brief-sky">
      <span className="brief-landscape" aria-hidden="true" />
      <div className="brief-stamp">{t('tagline')} <span>·</span> <time dateTime={data.as_of}>{formatChinaTime(data.as_of)}</time></div>
      <h1>{headline(data, admin, t)}</h1>
    </section>
    <div className="brief-body">
      {onboarding && <FirstInspection data={data} onOpen={onOpen} />}
      <div className="brief-domains">
        <section>
          <h2><Activity />{t('operationsHealth')}</h2>
          <strong className={c.incomplete || c.overdue ? 'attention' : ''}>{data.license_status !== 'active'
            ? t('briefRestricted') : c.incomplete || c.overdue
            ? t('healthPending', { n: c.incomplete + c.overdue })
            : currentSchedule(data) ? t('healthKnown', { n: c.completed }) : t('healthIndeterminate')}</strong>
          <p>{c.assets ? t('coverage', c) : t('start')}</p>
          {c.jobs > 0 && <p>{t('briefScheduleOnly')}</p>}
          {manual && <p className={['success', 'queued', 'running'].includes(manual.status) ? '' : 'attention'}>
            {t('manualInspection')} · {t('run_' + manual.status, { defaultValue: t('unknown') })} ·{' '}
            <time dateTime={manual.at}>{formatChinaTime(manual.at)}</time>
          </p>}
        </section>
        <section>
          <h2><ShieldCheck />{t('identitySecurity')}
            <button className="brief-security-link" onClick={() => onOpen('security')}>{t('seeCoverage')} <ArrowRight /></button>
          </h2>
          {security && (security.open_incidents > 0 || !!security.recent_assets) && <strong className={security.open_incidents ? 'attention' : ''}>
            {t('identityPending', { n: security.open_incidents })}
          </strong>}
          <p>{security?.applicable === 0 ? t('briefOtherScope') : security?.recent_assets
            ? t('identityVisibility', { n: security.recent_assets, window: security.window_minutes })
            : t('identityUnknown')}</p>
          {security && !!(security.incomplete || security.stale || security.unassigned) &&
            <p className="attention">{t('briefIdentityReasons', security)}</p>}
          {!!security?.not_applicable && <p>{t('briefIdentityExcluded', { n: security.not_applicable })}</p>}
          {!!security?.continuity_warnings && <p className="attention">
            {t('continuityWarning', { n: security.continuity_warnings })}
          </p>}
          {security && !security.open_incidents && !identityHasGaps(security) && <p>{t('noSecurityPass')}</p>}
        </section>
      </div>
      {data.uncertain_actions > 0 && <div className="brief-line urgent">
        <CircleAlert /><span>{t('verifyCount', { n: data.uncertain_actions })}</span>
        <button onClick={() => onOpen('approvals')}>{t('verify')} <ArrowRight /></button>
      </div>}
      {!onboarding && <CurrentWork data={data} admin={admin} onOpen={onOpen} />}
      {priority && <section className="brief-ticket" key={priority.updated_at + priority.title}>
        <div className="brief-row">
          <span className={['critical', 'high'].includes(priority.severity) ? 'urgent' : 'attention'}>
            <CircleAlert /> {t('severity_' + priority.severity, { defaultValue: t('unknown') })}
          </span>
          <span>{t('open', { n: data.open_incidents })}</span>
        </div>
        <h2>{priority.rule_id ? t('rule_' + priority.rule_id, { defaultValue: priority.title }) : priority.title}</h2>
        {priority.login_finding && <p className="brief-analysis">{t(priority.login_finding)} · {t('reviewAdvice')}</p>}
        <p>{t('related', { n: priority.asset_count })} · {t(priority.analysis ? 'analysisReady' : investigating ? 'briefDiagnosing' : 'analysisMissing')}</p>
        {priority.analysis && <p className="brief-analysis">{t('summary')} · {priority.analysis}</p>}
        <div className="brief-options">
          <button className="brief-primary" onClick={() => onOpen('incidents', selected)}>
            {t(selected ? 'openInvestigation' : 'view')} <ArrowRight />
          </button>
          <details>
            <summary>{t('basis')} <ChevronDown /></summary>
            <p>
              {priority.evidence_count ? t('records', { n: priority.evidence_count }) : t('noRecords')}
              {t('updated', { time: formatChinaTime(priority.updated_at) })}
              {data.open_incidents > 1 && t('rank')}
            </p>
          </details>
        </div>
      </section>}
      {data.inspections && data.inspections.applicable > 0 && <div className="brief-line">
        <Activity /><span className={data.inspections.active_high || data.inspections.assigned < data.inspections.applicable ? 'attention' : ''}>{t('fleetBrief', data.inspections)}</span>
        <button onClick={() => onOpen('fleet')}>{t('nav_fleet')} <ArrowRight /></button>
      </div>}
      {files && Boolean(fileReview) && <div className="brief-line">
        <ShieldCheck /><span className={files.changed ? 'attention' : ''}>{t('fileReviewSummary', files)}</span>
        <button onClick={() => onOpen('baselines')}>{t('fileReviewOpen')} <ArrowRight /></button>
      </div>}
      {listeners && Boolean(listenerReview) && <div className="brief-line">
        <Network /><span className={listeners.changed ? 'attention' : ''}>{t('listenerSummary', listeners)}</span>
        <button onClick={() => onOpen('listeners')}>{t('listenerOpen')} <ArrowRight /></button>
      </div>}
      {!onboarding && data.license_status !== 'active' && <div className="brief-line">
        <ShieldCheck /><span>{t('restricted')}</span>
        <button onClick={() => onOpen('license')}>{t('seeLicense')} <ArrowRight /></button>
      </div>}
      {!onboarding && <section className="brief-coverage">
        <div className="brief-row">
          <h2>{t('inspections')}</h2>
          <button onClick={() => onOpen(!c.assets ? 'assets' : 'collection')}>
            {t(!c.assets ? 'add' : !c.jobs ? 'schedule' : 'history')} <ArrowRight />
          </button>
        </div>
        {gaps.length > 0 && <p className="attention">{gaps.join(' · ')} · {t('gaps')}</p>}
        {uncovered > 0 && <p>{t('notCovered', { n: uncovered })}</p>}
        {inProgress.length > 0 && <p>{inProgress.join(' · ')}</p>}
        {!c.jobs && <p>{t('noSchedule')}</p>}
        {c.next_at && <p className="brief-next"><CalendarClock /> {t('next')}　{formatChinaTime(c.next_at)}</p>}
      </section>}
      <section className="brief-history">
        <div className="brief-row">
          <h2>{t('activity')}</h2>
          {admin && <button onClick={() => onOpen('im')}>{t('nav_im')} <ArrowRight /></button>}
        </div>
        {!activity.length && <p>{t('noActivity')}</p>}
        {activity.map((item, i) => <div className="brief-event" key={i}>
          {item.icon}<span>{item.label}</span><time dateTime={item.at}>{formatChinaTime(item.at)}</time>
        </div>)}
      </section>
    </div>
  </>;
}

export function OperationsBrief({ request, admin, onOpen, onLogout, username }: Props) {
  const { t } = useLanguage();
  const [data, setData] = useState<Brief | null>(null);
  const [failed, setFailed] = useState(false);
  const [reload, setReload] = useState(0);
  const [logoutFailed, setLogoutFailed] = useState(false);

  useEffect(() => {
    let controller: AbortController | undefined;
    let timer: number | undefined;
    let disposed = false;
    async function refresh() {
      window.clearTimeout(timer);
      controller?.abort();
      if (document.hidden) { controller = undefined; return; }
      const current = new AbortController();
      controller = current;
      const deadline = window.setTimeout(() => current.abort(), 15000);
      try {
        const next = await request<Brief>('/api/dashboard/brief', { signal: current.signal, cache: 'no-store' });
        if (disposed || controller !== current) return;
        setData(next);
        setFailed(false);
      } catch {
        if (!disposed && controller === current) setFailed(true);
      } finally {
        window.clearTimeout(deadline);
        if (!disposed && !document.hidden && controller === current) timer = window.setTimeout(refresh, 60000);
      }
    }
    void refresh();
    document.addEventListener('visibilitychange', refresh);
    return () => {
      disposed = true;
      document.removeEventListener('visibilitychange', refresh);
      controller?.abort();
      window.clearTimeout(timer);
    };
  }, [request, reload]);

  return <div className="brief-shell">
    <header className="brief-top">
      <strong><span className="brand-mark" aria-hidden="true" />{t('brand')}</strong>
      <nav aria-label={t('navigation')}>
        <span aria-current="page">{t('nav_brief')}</span>
        <button onClick={() => onOpen('collection')}>{t('inspectLog')}</button>
        {admin && <button onClick={() => onOpen('notifications')}>{t('nav_notifications')}</button>}
        <button onClick={() => onOpen('overview')}><LayoutGrid />{t('console')}</button>
      </nav>
      <LanguageSwitch user={username} />
      <button onClick={() => onLogout().catch(() => setLogoutFailed(true))}><LogOut />{t('signOut')}</button>
    </header>
    <main>
      {logoutFailed && <p role="alert">{t('logoutFailed')}</p>}
      {failed && <div className="brief-line urgent" role="alert">
        <span>{t('unavailable')}</span>
        <button onClick={() => setReload(n => n + 1)}><RefreshCcw />{t('reload')}</button>
      </div>}
      {!data && !failed && <p role="status">{t('loading')}</p>}
      {data && !failed && <Report data={data} admin={admin} onOpen={onOpen} />}
    </main>
  </div>;
}
