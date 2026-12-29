import { useLanguage } from '../i18n';
import { formatChinaTime } from '../time';

type Check = {
  supporting: number;
  counter: number;
  unknown: number;
  gaps: Record<string, number>;
  citations: Array<{
    relation: 'supporting' | 'counter';
    observed_at: string;
    evidence_ids: string[];
  }>;
};

export type LoginCorrelation = {
  evaluated: number;
  skipped: number;
  files: Check;
  listeners: Check;
};

export function LoginChecks({ summary }: { summary: LoginCorrelation }) {
  const { t } = useLanguage();
  return <section className="login-checks" aria-label={t('independentChecks')}>
    <h3>{t('independentChecks')}</h3>
    <p>{t('checkWindow', { n: summary.evaluated })}</p>
    {summary.skipped > 0 && <p>{t('checkSkipped', { n: summary.skipped })}</p>}
    {(['files', 'listeners'] as const).map(kind => {
      const check = summary[kind];
      return <div className="login-signal" key={kind}>
        <strong>{t('check_' + kind)}</strong>
        <div className={check.supporting ? 'login-signal-change' : ''}>
          {t('checkCounts', { changed: check.supporting, same: check.counter, gaps: check.unknown })}
        </div>
        {check.unknown > 0 && <p>{Object.entries(check.gaps).map(([key, n]) =>
          t('checkGap_' + key, { n, defaultValue: t('checkGap_incomplete', { n }) }),
        ).join(' · ')}</p>}
        {check.citations.length > 0 && <details>
          <summary>{t('checkRefs', { n: check.citations.length })}</summary>
          {check.citations.map(sample => <div key={sample.evidence_ids.join('-')}>
            <time dateTime={sample.observed_at}>{formatChinaTime(sample.observed_at)}</time>
            {t('checkRef_' + sample.relation)}
            {sample.evidence_ids.map(ref => <code key={ref}>{ref}</code>)}
          </div>)}
        </details>}
      </div>;
    })}
    <p>{t('checkCaution')}</p>
  </section>;
}
