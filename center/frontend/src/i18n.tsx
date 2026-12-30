import i18n from 'i18next';
import { initReactI18next, useTranslation } from 'react-i18next';
import zhCN from 'antd/locale/zh_CN';
import enUS from 'antd/locale/en_US';
import { preferences, type Locale } from '../../../frontend_shared/preferences';
import zhInspection from './locales/zh-CN/inspection.json';
import enInspection from './locales/en-US/inspection.json';
import zhConsole from './locales/zh-CN/console.json';
import enConsole from './locales/en-US/console.json';
import zh from './locales/zh-CN/common.json';
import en from './locales/en-US/common.json';

export type { Locale };
export const languageOptions = [
  { value: 'zh-CN', label: '简体中文' },
  { value: 'en-US', label: 'English' },
];

const settings = preferences('center');
i18n.on('languageChanged', (language) => {
  document.documentElement.lang = language;
  document.title = i18n.t('title');
});
void i18n.use(initReactI18next).init({
  lng: settings.initial,
  fallbackLng: 'zh-CN',
  resources: { 'zh-CN': { translation: zh, console: zhConsole, inspection: zhInspection }, 'en-US': { translation: en, console: enConsole, inspection: enInspection } },
  interpolation: { escapeValue: false },
  initAsync: false,
});

// Non-component helpers and column definitions read the current locale at render time.
export function translate(key: keyof typeof zhConsole, values?: Record<string, unknown>) {
  return i18n.t(key, { ns: 'console', replace: values });
}

export function inspectionTierLabel(id: string) {
  const key = 'tier_' + id.replace(/^linux_fleet_/, '');
  return i18n.t(key, { ns: 'inspection', defaultValue: id });
}

export function signedIn(username: string, restored: boolean) {
  void i18n.changeLanguage(settings.signedIn(username, restored));
}

export function useLanguage() {
  const { t, i18n: instance } = useTranslation();
  const language = instance.language;
  return { t, language, locale: language === 'en-US' ? enUS : zhCN };
}

export function LanguageSwitch({ user }: { user?: string }) {
  const { language } = useLanguage();
  return <select className="language-switch" aria-label="语言 / Language" value={language}
    onChange={(event) => {
      const next = event.target.value as Locale;
      settings.select(next, user);
      void i18n.changeLanguage(next);
    }}>
    {languageOptions.map(({ value, label }) => <option key={value} value={value}>{label}</option>)}
  </select>;
}
