const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { mockServices } = require('./fixtures.cjs');

async function inspection(browser, operator = false) {
  const page = await browser.newPage({ viewport: { width: 1440, height: 970 }, serviceWorkers: 'block' });
  const output = process.env.WARDFINCH_SCREENSHOTS;
  const screen = async (name) => {
    if (!output) return;
    fs.mkdirSync(output, { recursive: true });
    const file = path.join(output, 'inspection-' + name + '.png');
    if (name.endsWith('-390') && !await page.locator('.ant-drawer-content:visible').count()) {
      await page.locator('.fleet-workspace').screenshot({ path: file, animations: 'disabled' });
    } else {
      await page.screenshot({ path: file, animations: 'disabled' });
    }
  };
  const button = (name) => page.getByRole('button', { name, exact: true });
  const text = (value) => page.getByText(value, { exact: true }).first().waitFor();
  const widths = async (name) => {
    for (const width of [390, 768, 1080, 1440]) {
      await page.setViewportSize({ width, height: 970 });
      if (name === 'unmatched' && width === 390) {
        const positions = await page.getByRole('group', { name: 'Filter by advisory assessment' })
          .locator('button').evaluateAll(nodes => nodes.map(node => Math.round(node.getBoundingClientRect().top)));
        assert.equal(positions.length, 5);
        assert(positions[4] > positions[3]);
        assert(positions[0] === positions[1] && positions[1] < positions[2] && positions[2] === positions[3]);
      }
      assert(await page.evaluate(() => document.body.scrollWidth <= window.innerWidth + 1), name + ' overflow ' + width);
      if (!operator && [390, 1440].includes(width)) await screen(name + '-' + width);
    }
  };
  const writes = [];
  const tiers = [
    ['fast', 5, ['resources', 'services', 'processes', 'system_events'], ['procfs', 'df', 'systemctl', 'ps', 'journal_or_syslog']],
    ['security', 30, ['accounts', 'ssh_policy', 'file_policy', 'bindings', 'network_policy', 'authentication'], ['local_accounts', 'ssh_config', 'stat', 'ss', 'firewall_summary', 'auth_log']],
    ['software', 360, ['platform', 'packages', 'components'], ['os_release', 'dpkg_or_rpm', 'procfs']],
    ['daily', 1440, ['platform', 'packages', 'components', 'reboot'], ['os_release', 'dpkg_or_rpm', 'procfs']],
  ].map(([tier, interval_minutes, checks, requires]) => ({ tier, interval_minutes, checks, requires }));
  const rules = {
    resources: ['cpu_high', 'memory_high', 'iowait_high', 'swap_high', 'disk_high', 'inode_high', 'host_restart'],
    services: ['service_down', 'service_restarts', 'service_change'],
    processes: ['process_high'],
    system_events: ['log_oom', 'log_io', 'log_readonly', 'log_kernel', 'log_crash', 'log_service', 'log_clock', 'log_restart'],
    authentication: ['auth_failure', 'auth_root', 'auth_privilege'],
    accounts: ['account_change', 'privilege_change', 'authorized_keys_change', 'extra_uid_zero', 'file_writable'],
    file_policy: ['file_change', 'file_writable'],
    ssh_policy: ['ssh_root', 'ssh_empty', 'ssh_config_change'],
    network_policy: ['connection_surge', 'firewall_change'],
    bindings: ['listener_change'],
    platform: ['platform_eol'],
    packages: ['vendor_advisory', 'package_eol'],
    nginx_access: ['web_denials', 'web_missing_paths', 'web_rate_limited', 'web_server_errors'],
    components: ['component_mismatch'],
    reboot: ['reboot_required'],
  };
  const { errors, now, brief } = await mockServices(page, 'center', {
    inspection: [...tiers, { tier: 'nginx', interval_minutes: 5, checks: ['nginx_access'], requires: ['python3'] }].map((entry, index) => ({
      ...entry, version: 1, applicable: 4, assigned: Math.max(0, 2 - index),
      rules: Object.fromEntries(entry.checks.map(key => [key, rules[key]])),
    })),
  });
  page.setDefaultTimeout(30000);
  const facts = { inode: 76, disk: 94, cpu: 22, memory: 67, swap: 4, iowait: 2, load: [1, 0.9, 0.7] };
  const host = 'gateway-01';
  const finding = {
    finding_id: 'finding1', asset_id: host, severity: 'high', rule_id: 'disk_high', check_id: 'resources',
    subject: 'host', state: 'open', observed_at: now, revision: 2, run_id: 'run_1', facts: { threshold: 90, samples: [94] },
    version: 1, review_id: 'a'.repeat(64), actions: ['confirm', 'verify', 'maintenance', 'exception'], history: [],
    related: [{ asset_id: host, rule_id: 'log_io', observed_at: now, run_id: 'run_2', finding_id: 'finding2' }],
    investigation: { support: { run_id: 'run_1', check_id: 'resources', observed_at: now },
      counter: { run_id: 'run_3', check_id: 'resources', observed_at: now }, alternative: 'temporary_load' },
    gaps: { ssh_policy: 'denied' }, window_minutes: 30,
  };
  const coverage = {
    applicable: 6, assigned: 2, complete: 1, assets: [
      { asset_id: host, status: 'incomplete', tiers: { fast: 'ok', security: 'incomplete', software: 'ok', daily: 'ok' } },
      { asset_id: 'gateway-02', status: 'ok', tiers: { fast: 'ok', security: 'ok', software: 'ok', daily: 'ok' } },
    ],
  };
  brief.inspections = { applicable: 6, assigned: 2, complete: 1, active_high: 1, affected: 1, updates: 'current' };
  const profile = { profile_id: 'p1', enabled: true, asset_ids: [host, 'gateway-02'], tiers: tiers.map(t => t.tier),
    jobs: Object.fromEntries(tiers.map(t => [t.tier, 'wf_p1_' + t.tier])) };
  let approved = false, preview = null, failSearch = false;
  let imported = false;
  let releasePreview;
  const pendingPreview = new Promise(resolve => { releasePreview = resolve; });
  const software = { status: 'incomplete', package_status: 'current', total: 1, observed_at: now,
    reboot_observed_at: now, platform: { distro: 'ubuntu', release: '22.04', kernel: '5.15.0', arch: 'x86_64', boot_epoch: 1700000000, reboot: 'required' },
    components: [{ id: 'nginx', installed: '1.24.0-2', active: true, running: '1.22.0', state: 'mismatch', sources: ['package', 'process', 'declaration'] },
      { id: 'nodejs', installed: null, active: false, running: null, state: 'unverified', sources: [] }],
    items: [{ name: 'libssl3', version: '3.0.2-1', manager: 'deb', arch: 'amd64', source: 'openssl', source_version: '3.0.2-1' }],
    changes: [{ name: 'nginx', kind: 'changed', before: ['1.22.0'], after: ['1.24.0-2'], arch: 'amd64' }], change_count: 1, changed_at: now };
  await page.route('**/api/**', async route => {
    const req = route.request();
    const url = new URL(req.url()), p = url.pathname;
    const reply = json => route.fulfill({ json });
    if (operator && p === '/api/auth/login') return reply({ username: 'ops', role: 'operations_user' });
    if (p === '/api/security/coverage') return reply({ inspections: coverage });
    if (p === '/api/security/findings') return reply({ total: 1, items: [finding] });
    if (p === '/api/security/findings/finding1') return reply(finding);
    const external = '/api/assets/' + host + '/inspection/reports';
    if (p === external) return reply({ items: [
      { format: 'cyclonedx', tier: 'software', revision: 'c'.repeat(64), report: imported ? {
        status: 'recent', imported_at: now, observed_at: now, summary: {
          components: 1, versioned: 1, unclassified: 0, unknown_version: 0, ecosystems: { maven: 1 },
          cves: ['CVE-2099-10101'], cve_count: 1, excluded: 0, unlinked: 0,
        },
      } : null },
      { format: 'ecs', tier: 'security', revision: null, report: null },
      { format: 'sarif', tier: 'security', revision: 's'.repeat(64), report: {
        status: 'unknown', imported_at: now, observed_at: null,
        summary: { results: 1, suppressed: 0, levels: { warning: 1 }, checks: { cleartext: 1 } },
      } },
    ] });
    if (p === external + '/cyclonedx') {
      assert.equal(req.method(), 'POST');
      assert.equal(req.headers()['if-match'], '"' + 'c'.repeat(64) + '"');
      assert.equal(req.postDataJSON().bomFormat, 'CycloneDX');
      writes.push(p);
      imported = true;
      return reply({});
    }
    if (p === '/api/security/updates') return reply({ status: 'current', version: 7, key_installed: true,
      online: true, expires_at: now, installed_at: now, catalogs: [{ distro: 'ubuntu', release: '22.04', source: 'https://ubuntu.com/security/notices', support_end: '2027-01-01' }] });
    if (p === '/api/security/inspection-report') {
      const days = Number(url.searchParams.get('days') || 1);
      return reply({ coverage, days, start: now, as_of: now, new: 3, resolved: 2, active_high: 1, assets_affected: 1,
        by_severity: { high: 1, medium: 2 }, by_state: { open: 2, verifying: 1 },
        rule_review: [{ rule_id: 'disk_high', new: 3, resolved: 2, upgraded: 0, reviewed: 4,
          false_positive: 1, verification_failed: 0 }],
        trend: Array.from({ length: days }, (_, i) => ({ date: '2026-12-' + (22 + i), new: i % 3, resolved: i % 2, upgraded: 0 })) });
    }
    if (p === '/api/inspection/profiles' && req.method() === 'GET') return reply({ items: [profile] });
    if (p === '/api/assets/' + host + '/inspection') return reply({ asset_id: host, as_of: now, tiers: tiers.map(t => ({
      ...t, status: t.tier === 'security' ? 'incomplete' : 'ok', job_id: profile.jobs[t.tier],
      checks: t.checks.map(check_id => ({
        check_id, status: check_id === 'ssh_policy' ? 'denied' : 'ok', run_id: 'run_1', observed_at: now,
        details: check_id === 'resources' ? facts : check_id === 'bindings' ? { wildcard: 2, loopback: 1, specific: 3 }
          : check_id === 'system_events' ? { source: 'journal', count: 45, continuity: 'rotated', categories: { log_oom: { count: 2, first: now, last: now } } } : {},
        ...(check_id === 'bindings' ? { baseline: { version: approved ? 1 : 0, status: approved ? 'approved' : 'candidate',
          review_id: 'b'.repeat(64), changes: [], can_restore: false } } : {}),
      })),
    })) });
    if (p === '/api/assets/' + host + '/software') {
      if (failSearch) return route.fulfill({ status: 503, json: { detail: 'private-diagnostic' } });
      return reply(software);
    }
    if (p === '/api/assets/' + host + '/metrics') return reply({ status: 'current', total: 30,
      items: Array.from({ length: 30 }, (_, i) => ({ ...facts, cpu: i % 2 ? 32 + i : 12 + i, observed_at: new Date(Date.parse(now) - 300000 * i).toISOString() })) });
    if (p === '/api/assets/' + host + '/advisories') {
      const view = url.searchParams.get('scope');
      const term = url.searchParams.get('q');
      const items = view === 'unmatched' ? ['local-utils', 'auxlibs', 'custom-app'].filter(name => name.includes(term || ''))
        .map(name => ({ package: name, arch: 'amd64', version: '2.0', source: name, state: 'unmatched', cves: [],
          compared_version: '2.0', advisory_id: null, fix: null, severity: null })) :
        view === 'review' || term && term !== 'CVE-2099-12345' ? [] :
          [{ package: 'libssl3', advisory_id: 'USN-999999-1', arch: 'amd64', severity: 'high', version: '3.0.2-1',
            state: 'fix_available', fix: '3.0.2-2', cves: ['CVE-2099-12345'], kev_cves: ['CVE-2099-12345'], source: 'openssl' }];
      return reply({ status: 'current', inventory_status: 'incomplete', support: 'in_support', items,
        kev_count: 1, lifecycle_count: 1, lifecycle: [{ package: 'nginx', arch: 'amd64', version: '1.22.0',
          support: 'expired', support_end: '2025-01-01' }],
        counts: { all: 1, affected: 1, review: 0, unmatched: 3 }, version: 7, total: items.length, uncovered: 3 });
    }
    if (req.method() === 'POST' && !p.startsWith('/api/auth')) {
      writes.push(p);
      if (p.endsWith('/review')) {
        assert.deepEqual(req.postDataJSON(), { action: 'confirm', review_id: finding.review_id });
        finding.state = 'confirmed'; finding.actions = ['plan', 'verify']; return reply({});
      }
      if (p.endsWith('/baselines/bindings')) {
        assert.equal(req.postDataJSON().review_id, 'b'.repeat(64)); approved = true; return reply({});
      }
      if (p.endsWith('/profiles/preview')) {
        preview = req.postDataJSON();
        await pendingPreview;
        return reply({ preview_id: 'p2', asset_count: preview.asset_ids.length, expires_at: '2099-01-01T00:00:00Z', version: 1,
          tiers: tiers.filter(t => preview.tiers.includes(t.tier)).map(t => ({ ...t, reads_per_run: t.checks.length * preview.asset_ids.length })) });
      }
      if (p.endsWith('/profiles')) {
        assert.deepEqual(req.postDataJSON(), { ...preview, preview_id: 'p2' });
        return reply(profile);
      }
      if (p.endsWith('/updates/import')) return route.fulfill({ status: 422, json: { detail: 'private-diagnostic' } });
      if (p.endsWith('/updates/sync')) return reply({ version: 8 });
      if (p.endsWith('/run')) return reply({ run_id: 'run_now' });
      throw new Error('Unexpected write ' + p);
    }
    return route.fallback();
  });
  try {
    await page.goto('http://wardfinch.test/#security');
    await page.locator('.language-switch').selectOption('en-US');
    await page.locator('input:not([type="password"])').first().fill('fixture');
    await page.locator('input[type="password"]').fill('local-test-placeholder');
    await page.locator('button[type="submit"]').click();
    await text('Linux host inspections');
    await text('Disk usage high');
    assert.equal(new URL(page.url()).hash, '');
    assert.deepEqual(writes, []);
    await widths('risks');
    await page.locator('.fleet-finding').first().click();
    await text('Evidence and review');
    await text('run_3');
    await text('Alternative explanation to check');
    await text('Disk I/O error');
    if (!operator) {
      await button('Confirm finding').click();
      await button('Save decision').click();
      await text('Confirmed');
    }
    await page.locator('.ant-drawer-close').last().click();
    await button('Hosts').click();
    await page.locator('.fleet-host').first().click();
    await text('CPU usage');
    await widths('metrics');
    await button('Checks').click();
    await text('Permission denied');
    if (!operator) {
      await button('Publish baseline').click();
      await button('Confirm baseline').click();
      assert(approved);
    }
    await button('Software').click();
    await text('libssl3');
    await text('1.22.0');
    await text('Declared running version');
    await text('Nginx');
    const other = page.locator('details.fleet-unobserved');
    await other.getByText('1 component without evidence', { exact: true }).click({ timeout: 6000 });
    await other.getByText('Node.js', { exact: true }).waitFor();
    await other.locator('summary').click();
    await text('Reboot check time');
    await widths('software');
    if (!operator) {
      failSearch = true;
      await page.getByPlaceholder('Search installed packages').fill('hidden');
      await page.getByPlaceholder('Search installed packages').press('Enter');
      await text('Unable to load inspection data');
      assert(!await page.getByText('private-diagnostic').count());
      failSearch = false;
    }
    await button('Advisories').click();
    await text('USN-999999-1');
    await text('CVE-2099-12345');
    const filtered = page.waitForResponse(r => r.url().includes('/advisories?scope=kev'));
    await button('Known exploited (1)').click();
    await filtered;
    await text('CISA KEV · CVE-2099-12345');
    await page.locator('summary').filter({ hasText: 'Package support' }).click();
    await page.locator('details[open] .fleet-row').filter({ hasText: '2025-01-01' }).waitFor();
    await text('Package data is current. Other software checks have gaps.');
    await button('Unmatched (3)').click();
    await text('local-utils');
    await text('custom-app');
    assert.equal(await page.getByText('USN-999999-1').count(), 0);
    await widths('unmatched');
    const lookup = page.getByPlaceholder('Package, advisory ID or CVE');
    await lookup.fill('custom-app');
    await lookup.press('Enter');
    await text('custom-app');
    assert.equal(await page.getByText('local-utils').count(), 0);
    await button('Needs review (0)').click();
    await text('No results for these filters.');
    await lookup.fill('CVE-2099-12345');
    await lookup.press('Enter');
    await button('Affected (1)').click();
    await text('USN-999999-1');
    await button('External reports').click();
    await text('Unencrypted transport');
    const input = page.getByLabel('Import CycloneDX', { exact: true });
    if (operator) {
      assert.equal(await input.count(), 0);
    } else {
      assert(await page.getByLabel('Import ECS', { exact: true }).isDisabled());
      await input.setInputFiles({ name: 'sample.cdx.json', mimeType: 'application/json',
        buffer: Buffer.from(JSON.stringify({ bomFormat: 'CycloneDX' })) });
      assert(!imported);
      await page.locator('.ant-modal').getByRole('button', { name: 'Import summary' }).click();
      await page.getByText('Reported CVEs (up to 50)', { exact: true }).click();
      await text('CVE-2099-10101');
      assert(imported);
    }
    await widths('external');
    await page.locator('.ant-drawer-close').last().click();
    await button('Profiles').click();
    if (operator) {
      assert.equal(await button('New profile').count(), 0);
    } else {
      await button('New profile').click();
      assert.equal(await page.getByRole('checkbox', { name: /Nginx requests/ }).isChecked(), false);
      await button('Select available hosts').click();
      const requested = page.waitForRequest(r => r.url().endsWith('/profiles/preview') && r.method() === 'POST');
      await button('Preview reads').click();
      await requested;
      try {
        const next = page.locator('.ant-drawer-footer button.ant-btn-primary');
        await next.locator('.ant-btn-loading-icon').waitFor({ timeout: 5000 });
        assert.equal(await button('Preview reads').count(), 1, 'Loading must preserve the accessible name');
        assert(await next.isDisabled(), 'Do not submit the same preview twice');
        assert.equal(await next.getAttribute('aria-busy'), 'true');
        assert.equal(await button('Enable profile').count(), 0);
      } finally { releasePreview(); }
      await text('Review collection scope');
      assert.equal(preview.asset_ids.length, 4);
      await button('Enable profile').waitFor();
      assert(await button('Enable profile').isEnabled());
      assert.equal(await button('Enable profile').getAttribute('aria-busy'), 'false');
      await widths('preview');
      await button('Enable profile').click();
      await text('Inspection profile enabled');
      await page.locator('.fleet-run').first().click();
      await text('Inspection queued');
    }
    await button('Security updates').click();
    await text('Ubuntu 22.04');
    if (!operator) {
      await page.locator('.fleet-upload input').setInputFiles({ name: 'sample.json', mimeType: 'application/json', buffer: Buffer.from('{}') });
      await text('Update rejected. Check the signature, date and version.');
      assert(!await page.getByText('private-diagnostic').count());
      await button('Sync now').click();
      await text('Security data updated');
    }
    await button('Reports').click();
    await button('Last 7 days').click();
    await text('2026-12-22');
    await text('Review by rule');
    const download = page.waitForEvent('download');
    await button('Export CSV').click();
    const file = await download;
    assert(fs.readFileSync(await file.path(), 'utf8').includes('Disk usage high'));
    assert(!fs.readFileSync(await file.path(), 'utf8').includes('gateway-01'));
    await page.locator('.language-switch').selectOption('zh-CN');
    await text('Linux 主机巡检');
    await widths('weekly-zh');
    await button('风险').click();
    await text('磁盘使用率过高');
    await page.getByRole('tab', { name: '检测规则', exact: true }).click();
    await text('主机巡检规则 · 43 条');
    const groups = page.locator('.fleet-rule-groups');
    await groups.getByRole('button', { name: /软件清单/ }).click();
    await text('匹配厂商安全公告');
    await page.locator('.language-switch').selectOption('en-US');
    await text('Host inspection rules · 43');
    await text('Vendor advisory match');
    await groups.getByRole('button', { name: /Daily reconciliation/ }).click();
    await text('System requests reboot');
    await text('Every 6 hours');
    await text('Enabled on 2 of 4 hosts');
    await text('Collection template rules · 11');
    if (!operator) await screen('rules');
    await button('Host inspections').click();
    await text('Linux host inspections');
    if (operator) assert.deepEqual(writes, []);
    assert.deepEqual(errors, []);
    console.log('Inspection workflows passed', operator ? 'operator' : 'administrator');
  } catch (error) {
    await screen('failure');
    throw error;
  } finally { await page.close(); }
}

module.exports = async browser => { await inspection(browser); await inspection(browser, true); };

if (require.main === module) (async () => {
  const { chromium } = require('playwright-core');
  const browser = await chromium.launch({ headless: true, channel: 'chrome', chromiumSandbox: true });
  try { await module.exports(browser); } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
