export type Locale = 'zh-CN' | 'en-US';

function supported(value?: string | null): Locale | undefined {
  return value === 'en-US' || value === 'zh-CN' ? value : undefined;
}

// Keep independent consoles and accounts isolated even on a shared browser.
export function preferences(service: 'center' | 'cloud') {
  const prefix = `wardfinch:${service}:language:`;
  const key = (user?: string) => prefix + (user ? 'user:' + user : 'login');
  const load = (user?: string) => {
    try { return supported(localStorage.getItem(key(user))); }
    catch { return undefined; }
  };
  const save = (locale: Locale, user?: string) => {
    try { localStorage.setItem(key(user), locale); }
    catch { /* Private browsing can disable storage. */ }
  };
  const configured = supported(document.documentElement.dataset.defaultLanguage);
  const browser = navigator.language.toLowerCase().startsWith('zh') ? 'zh-CN' : 'en-US';
  let loginChoice: Locale | undefined;
  return {
    initial: load() ?? configured ?? browser,
    select(locale: Locale, user?: string) {
      if (!user) loginChoice = locale;
      save(locale, user);
    },
    signedIn(user: string, restored: boolean) {
      const locale = loginChoice ?? load(user) ?? configured ?? (restored ? 'zh-CN' : load() ?? browser);
      loginChoice = undefined;
      save(locale, user);
      return locale;
    },
  };
}
