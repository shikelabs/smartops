// Invoked only by tests/verify_inspection_console.py with its disposable local Center.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');

async function exercise(browser, port, bundle) {
  assert(/^\d{1,5}$/.test(port) && Number(port) <= 65535);
  const base = 'http://127.0.0.1:' + port;
  const page = await browser.newPage({ viewport: { width: 1440, height: 970 }, serviceWorkers: 'block' });
  const errors = [];
  const text = value => page.getByText(value, { exact: true }).first().waitFor();
  const button = name => page.getByRole('button', { name, exact: true });
  const output = process.env.WARDFINCH_SCREENSHOTS;
  const capture = async name => {
    if (!output) return;
    fs.mkdirSync(output, { recursive: true });
    await page.mouse.move(1, 1);
    await page.screenshot({ path: path.join(output, 'live-' + name + '.png'), animations: 'disabled' });
  };
  page.setDefaultTimeout(15000);
  page.on('pageerror', error => errors.push(error.name));
  await page.route('**/*', route => {
    if (new URL(route.request().url()).origin === base) return route.continue();
    errors.push('external request');
    return route.abort();
  });
  page.on('response', response => {
    const url = new URL(response.url());
    if (response.status() >= 400 && !(url.pathname === '/api/auth/me' && response.status() === 401)) {
      errors.push(response.status() + ' ' + url.pathname);
    }
  });
  const run = async name => {
    const row = page.locator('.fleet-row').filter({ hasText: name });
    const response = page.waitForResponse(res => res.url().endsWith('/run') && res.request().method() === 'POST');
    await row.locator('.fleet-run').click();
    const started = await response;
    assert.equal(started.status(), 202, 'Cannot queue ' + name);
    const id = (await started.json()).run_id;
    assert(id);
    const end = Date.now() + 20000;
    while (Date.now() < end) {
      const status = await page.evaluate(async key => {
        const result = await fetch('/api/collection/runs/' + encodeURIComponent(key));
        return result.ok ? (await result.json()).status : 'error';
      }, id);
      if (status === 'success') return;
      assert(['queued', 'running'].includes(status), name + ' failed');
      await new Promise(resolve => setTimeout(resolve, 250));
    }
    assert.fail('No receipt for ' + name);
  };

  try {
    await page.goto(base + '/#security');
    await page.locator('.language-switch').selectOption('en-US');
    await page.locator('input:not([type="password"])').first().fill(process.env.SMARTOPS_CENTER_ADMIN_USERNAME);
    await page.locator('input[type="password"]').fill(process.env.SMARTOPS_CENTER_ADMIN_PASSWORD);
    await page.locator('button[type="submit"]').click();
    await text('Linux host inspections');
    await button('Security updates').click();
    await page.locator('.fleet-upload input').setInputFiles(bundle);
    await text('Security data updated');
    await button('New profile').click();
    await button('Select available hosts').click();
    const web = page.getByRole('checkbox', { name: /Nginx requests/ });
    assert(!await web.isChecked());
    await web.check();
    await button('Preview reads').click();
    await text('Review collection scope');
    await capture('profile-en');
    await button('Enable profile').click();
    await text('Inspection profile enabled');
    for (const tier of ['Health and logs', 'Identity and configuration', 'Software inventory',
      'Daily reconciliation', 'Health and logs', 'Identity and configuration', 'Nginx requests']) {
      await run(tier);
    }
    await page.locator('.fleet-workspace').getByRole('button', { name: 'Refresh', exact: true }).click();
    await button('Findings').click();
    await text('Vendor advisory match');
    assert.equal(await page.locator('.fleet-finding').count(), 2);
    await capture('findings-en');
    await page.locator('.language-switch').selectOption('zh-CN');
    await text('匹配厂商安全公告');
    await capture('findings-zh');
    await page.locator('.language-switch').selectOption('en-US');
    await page.locator('.fleet-finding').first().click();
    await text('Evidence and review');
    await text('FIXTURE-0');
    await button('Confirm finding').click();
    await button('Save decision').click();
    await text('Confirmed');
    await page.locator('.ant-drawer-close').last().click();
    await button('Hosts').click();
    await page.locator('.fleet-host').first().click();
    await button('Software').click();
    await text('1.22.1-1');
    await text('OpenSSH');
    await text('12 components without evidence');
    await capture('inventory-en');
    await page.locator('.language-switch').selectOption('zh-CN');
    await text('Linux 内核');
    await capture('inventory-zh');
    await page.locator('.language-switch').selectOption('en-US');
    await button('Advisories').click();
    await text('FIXTURE-0');
    await button('Known exploited (1)').click();
    await text('CISA KEV · CVE-2099-43210');
    await capture('advisories-en');
    await page.locator('.language-switch').selectOption('zh-CN');
    await button('未匹配 (2)').waitFor();
    await capture('advisories-zh');
    await page.locator('.language-switch').selectOption('en-US');
    await button('Unmatched (2)').click();
    await text('nginx');
    await text('openssh-server');
    await capture('unmatched-en');
    await button('Affected (1)').click();
    await text('FIXTURE-0');
    const query = page.getByPlaceholder('Package, advisory ID or CVE');
    await query.fill('FIXTURE-3');
    await query.press('Enter');
    await text('No results for these filters.');
    await button('All matches (48)').click();
    await text('FIXTURE-3');
    await button('External reports').click();
    await page.getByLabel('Import ECS', { exact: true }).setInputFiles({ name: 'synthetic.jsonl',
      mimeType: 'application/x-ndjson', buffer: Buffer.from(JSON.stringify({
        '@timestamp': new Date(Date.now() - 5000).toISOString(),
        event: { category: ['intrusion_detection'], kind: 'alert', risk_score_norm: 61 },
        message: 'synthetic-private-marker',
      })) });
    await page.locator('.ant-modal').getByRole('button', { name: 'Import summary' }).click();
    await text('Intrusion detection');
    assert(!(await page.locator('body').innerText()).includes('synthetic-private-marker'));
    await capture('external-en');
    await page.locator('.language-switch').selectOption('zh-CN');
    await text('入侵检测');
    await capture('external-zh');
    await page.locator('.language-switch').selectOption('en-US');
    await page.locator('.ant-drawer-close').last().click();
    await button('Reports').click();
    await button('Last 7 days').click();
    await page.locator('.fleet-workspace .fleet-table tbody tr').nth(6).waitFor();
    const exporting = page.waitForEvent('download');
    await button('Export CSV').click();
    const report = await exporting;
    assert.match(report.suggestedFilename(), /^WardFinch-\d{4}-\d{2}-\d{2}-7d-en-US\.csv$/);
    const csv = fs.readFileSync(await report.path(), 'utf8');
    assert.equal(csv.split('\r\n')[1], '"2","0","2","2","2","2"');
    assert.equal(csv.split('\r\n').length, 14);
    assert(csv.includes('Vendor advisory match'));
    assert(!/linux-|FIXTURE-|sample-|127\.0\.0\.1/.test(csv));
    await capture('report-en');
    await page.getByRole('tab', { name: 'Detection rules', exact: true }).click();
    await text('Host inspection rules · 43');
    await page.locator('.fleet-rule-groups').getByRole('button', { name: /Software inventory/ }).click();
    await text('Vendor advisory match');
    await text('Enabled on 2 of 2 hosts');
    await capture('rules-en');
    await page.locator('.language-switch').selectOption('zh-CN');
    await text('主机巡检规则 · 43 条');
    await text('匹配厂商安全公告');
    await capture('rules-zh');
    await page.locator('.language-switch').selectOption('en-US');
    await button('Host inspections').click();
    await button('Profiles').click();
    await button('Disable profile').click();
    await page.locator('.ant-popconfirm').getByRole('button', { name: 'Disable profile' }).click();
    await text('Profile disabled');
    // The authenticated browser cannot see withdrawn hosts' evidence via a bookmarked URL.
    const visibility = await page.evaluate(async () => {
      const read = async path => {
        const result = await fetch('/api/' + path);
        if (!result.ok || !result.headers.get('cache-control')?.includes('no-store')) throw Error('Read failed');
        return result.json();
      };
      const inventory = await read('assets/linux-0000/software');
      const risks = await read('security/findings');
      return [inventory.status, inventory.total, risks.total];
    });
    assert.deepEqual(visibility, ['unassigned', 0, 0]);
    assert.deepEqual(errors, []);
  } finally {
    if (errors.length) console.error(errors);
    await page.close();
  }
}

(async () => {
  const exe = process.env.CHROME_BIN;
  const browser = await chromium.launch({ headless: true, chromiumSandbox: true,
    ...(exe ? { executablePath: exe } : { channel: 'chrome' }) });
  try { await exercise(browser, process.argv[2], process.argv[3]); }
  finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
