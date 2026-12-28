import { useEffect, useState } from 'react';
import {
  ArrowRight, Bell, CalendarClock, CheckCircle2, ChevronDown, CircleAlert,
  Clock3, LayoutGrid, LogOut, RefreshCcw, ShieldCheck,
} from 'lucide-react';
import { formatChinaTime } from '../time';
import './operations-brief.css';

type Destination = 'overview' | 'assets' | 'collection' | 'incidents' | 'approvals' | 'notifications' | 'license' | 'im';
type Props = {
  admin: boolean;
  request: <T>(url: string, options?: RequestInit) => Promise<T>;
  onOpen: (section: Destination) => void;
  onLogout: () => Promise<void>;
};

type Brief = {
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
  priority: { title: string; severity: string; asset_count: number; updated_at: string; evidence_count: number; analysis: string | null } | null;
  open_incidents: number;
  pending_approvals: number;
  uncertain_actions: number;
  last_im_delivery: string | null;
  activity: { status: string; at: string; successful: number; total: number }[];
};

const severity: Record<string, string> = { critical: '严重', high: '高风险', medium: '中风险', low: '低风险' };
const runLabels: Record<string, string> = {
  missing_logs: '未完成，日志源不可用', queued: '排队中', running: '进行中', success: '完成', partial_failure: '部分失败', failed: '失败', cancelled: '已取消',
};

function headline(data: Brief, admin: boolean) {
  const c = data.coverage;
  if (data.uncertain_actions) return '执行结果待核实，请勿重复操作';
  if (data.priority && ['critical', 'high'].includes(data.priority.severity)) return '有高优先级风险需要关注';
  if (data.pending_approvals && admin) return `有 ${data.pending_approvals} 项操作等你决定`;
  if (c.overdue || c.incomplete) return '自动巡检未能全部完成';
  if (data.open_incidents) return `有 ${data.open_incidents} 个事件需要关注`;
  if (data.pending_approvals) return '有操作正在等待管理员审批';
  if (data.license_status !== 'active') return '请先确认本地中心的授权状态';
  if (!c.assets) return '欢迎使用 SmartOps，先接入第一台资产';
  if (c.scheduled < c.assets) return `还有 ${c.assets - c.scheduled} 台资产未安排自动巡检`;
  if (c.running || c.waiting) return '还有巡检结果待确认';
  return '各计划最近一次采集成功，暂无待办';
}

function Landscape() {
  return <svg className="brief-landscape" viewBox="0 0 450 180" preserveAspectRatio="xMaxYMax slice" aria-hidden="true">
    <circle fill="#ffd598" cx="310" cy="79" r="59" opacity=".1" />
    <circle fill="#ffd598" cx="310" cy="79" r="41" />
    <path fill="#30746d" d="M0 117Q64 74 86 89T176 70Q209 50 242 79T321 84L407 40L460 52V180H0Z" />
    <path fill="#1a544f" d="M0 138C62 94 95 122 147 87S201 117 263 106 343 49 460 71V180H0" />
    <path d="M194 40q7-2 11 4 4-8 13-8m-46 15q5-1 8 3 3-5 8-5m39-22q5 0 7 3 2-5 8-5" fill="none" stroke="#b9f0dc" strokeWidth="1.7" strokeLinecap="round" />
    {Array.from({ length: 26 }, (_, i) => (
      <path key={i} d={`M0 ${105+i*3} C92 ${145-i} 146 ${58+i*5} 237 ${112+i*2} S368 ${64+i*3} 460 ${86+i*4}`}
        fill="none" stroke="#69d4be" opacity={.32 + i*.016} />
    ))}
  </svg>;
}

function Report({ data, admin, onOpen }: Pick<Props, 'admin' | 'onOpen'> & { data: Brief }) {
  const { priority, coverage: c } = data;
  const gaps = [
    c.incomplete ? `${c.incomplete} 个计划未完整采集` : '',
    c.overdue ? `${c.overdue} 个计划逾期或缺少下次执行时间` : '',
  ].filter(Boolean);
  const inProgress = [
    c.waiting ? `${c.waiting} 个计划等待首次结果` : '',
    c.running ? `${c.running} 个计划正在排队或执行` : '',
  ].filter(Boolean);
  const uncovered = c.assets - c.scheduled;
  const activity = data.activity.map(run => ({
    at: run.at,
    icon: run.status === 'success' ? <CheckCircle2 /> : ['running', 'queued'].includes(run.status) ? <Clock3 /> : <CircleAlert />,
    label: `自动巡检${runLabels[run.status] ?? '状态未知'}${run.total && run.status !== 'missing_logs' ? ` · ${run.successful} / ${run.total} 台采集成功` : ''}`,
  }));
  if (data.last_im_delivery) {
    activity.push({ at: data.last_im_delivery, icon: <Bell />, label: '事件通知已送达消息通道' });
  }
  activity.sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
  return <>
    <section className="brief-sky">
      <Landscape />
      <div className="brief-stamp">AI 运维管家 <span>·</span> {formatChinaTime(data.as_of)}</div>
      <h1>{headline(data, admin)}</h1>
      <p>{c.assets ? `自动巡检覆盖 ${c.scheduled} / ${c.assets} 台资产。` : '接入资产后，为需要持续监测的服务设置定时巡检。'}
        {c.jobs > 0 && `最近采集成功的计划：${c.completed} / ${c.jobs}。`}</p>
    </section>
    <div className="brief-body">
      {data.uncertain_actions > 0 && <div className="brief-line urgent">
        <CircleAlert /><span>{data.uncertain_actions} 次执行结果待核实，请先确认远端状态。</span>
        <button onClick={() => onOpen('approvals')}>核对执行记录 <ArrowRight /></button>
      </div>}
      {data.pending_approvals > 0 && <div className="brief-line">
        <Clock3 /><span>{data.pending_approvals} 项操作等待{admin ? '你' : '管理员'}审批</span>
        <button onClick={() => onOpen('approvals')}>{admin ? '审阅工单' : '查看进度'} <ArrowRight /></button>
      </div>}
      {priority && <section className="brief-ticket" key={priority.updated_at + priority.title}>
        <div className="brief-row">
          <span className={['critical', 'high'].includes(priority.severity) ? 'urgent' : 'attention'}>
            <CircleAlert /> {severity[priority.severity] ?? '待评估'}
          </span>
          <span>共 {data.open_incidents} 个未处理事件</span>
        </div>
        <h2>{priority.title}</h2>
        <p>关联 {priority.asset_count} 台资产{priority.analysis ? ' · 已有 AI 分析' : ' · 暂无与最新证据匹配的 AI 分析'}</p>
        {priority.analysis && <p className="brief-analysis">AI 摘要 · {priority.analysis}</p>}
        <div className="brief-options">
          <button className="brief-primary" onClick={() => onOpen('incidents')}>查看事件中心 <ArrowRight /></button>
          <details>
            <summary>查看依据 <ChevronDown /></summary>
            <p>
              {priority.evidence_count ? `关联 ${priority.evidence_count} 条记录。` : '暂无关联记录。'}
              事件更新于 {formatChinaTime(priority.updated_at)}。
              {data.open_incidents > 1 && '优先展示风险最高的事件，同级按更新时间排序。'}
            </p>
          </details>
        </div>
      </section>}
      {data.license_status !== 'active' && <div className="brief-line">
        <ShieldCheck /><span>授权未处于正常激活状态，部分功能可能受限。</span>
        <button onClick={() => onOpen('license')}>查看许可证 <ArrowRight /></button>
      </div>}
      <section className="brief-coverage">
        <div className="brief-row">
          <h2>自动巡检</h2>
          <button onClick={() => onOpen(!c.assets ? 'assets' : 'collection')}>
            {!c.assets ? '接入资产' : !c.jobs ? '设置巡检计划' : '查看巡检记录'} <ArrowRight />
          </button>
        </div>
        {gaps.length > 0 && <p className="attention">{gaps.join('，')}。相关资产的最新状态尚未确认。</p>}
        {uncovered > 0 && <p>{uncovered} 台资产未安排自动巡检，无法持续判断状态。</p>}
        {inProgress.length > 0 && <p>{inProgress.join('，')}。</p>}
        {!c.jobs && <p>尚无启用的定时计划。手动检查不会计入自动巡检结果。</p>}
        {c.next_at && <p className="brief-next"><CalendarClock /> 下次计划时间　{formatChinaTime(c.next_at)}</p>}
      </section>
      <section className="brief-history">
        <div className="brief-row">
          <h2>管家动态</h2>
          {admin && <button onClick={() => onOpen('im')}>消息接入 <ArrowRight /></button>}
        </div>
        {!activity.length && <p>暂无自动巡检或事件消息送达记录。</p>}
        {activity.map((item, i) => <div className="brief-event" key={i}>
          {item.icon}<span>{item.label}</span><time dateTime={item.at}>{formatChinaTime(item.at)}</time>
        </div>)}
      </section>
    </div>
  </>;
}

export function OperationsBrief({ request, admin, onOpen, onLogout }: Props) {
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
      <strong><ShieldCheck />SmartOps</strong>
      <nav aria-label="管家导航">
        <span aria-current="page">管家简报</span>
        <button onClick={() => onOpen('collection')}>巡检记录</button>
        {admin && <button onClick={() => onOpen('notifications')}>通知设置</button>}
        <button onClick={() => onOpen('overview')}><LayoutGrid />控制台</button>
      </nav>
      <button onClick={() => onLogout().catch(() => setLogoutFailed(true))}><LogOut />退出</button>
    </header>
    <main>
      {logoutFailed && <p role="alert">退出失败，请检查网络后重试。</p>}
      {failed && <div className="brief-line urgent" role="alert">
        <span>数据暂不可用，当前风险和巡检状态未知。</span>
        <button onClick={() => setReload(n => n + 1)}><RefreshCcw />重新加载</button>
      </div>}
      {!data && !failed && <p role="status">正在汇总巡检和待办…</p>}
      {data && !failed && <Report data={data} admin={admin} onOpen={onOpen} />}
    </main>
  </div>;
}
