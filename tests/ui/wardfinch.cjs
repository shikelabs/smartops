const fs = require('fs');
const path = require('path');
const assert = require('node:assert/strict');
const { chromium } = require('playwright-core');
const { mockServices } = require('./fixtures.cjs');

const output = process.env.WARDFINCH_SCREENSHOTS;
if (output) fs.mkdirSync(output, { recursive: true });
async function test(browser, service) {
  const page = await browser.newPage({
    locale: 'en-US',
    timezoneId: 'Asia/Shanghai',
    viewport: { width: 1440, height: 970 },
    serviceWorkers: 'block',
  });
  const api = await mockServices(page, service);
  const { now, brief, baseline, channel, errors, requests } = api;
  const decisions = [], reconciled = [];
  const snapshot = async (name) => {
    if (output)
      await page.screenshot({
        path: path.join(output, service + '-' + name + '.png'),
        animations: 'disabled',
        fullPage: true,
      });
  };
  const language = (lang) => page.locator('.language-switch').selectOption(lang);
  const visible = async (text) => page.getByText(text, { exact: false }).first().waitFor();
  const noOverflow = async () =>
    assert.ok(
      await page.evaluate(() => document.body.scrollWidth <= window.innerWidth + 1),
      'page overflows ' + JSON.stringify(await page.evaluate(() => [window.innerWidth, document.body.scrollWidth])),
    );
  const inspectBrief = async (operator = false) => {
    for (const lang of ['zh-CN', 'en-US']) {
      const zh = lang === 'zh-CN';
      await language(lang);
      await visible(zh ? '身份安全' : 'Identity security');
      const work = page.locator('.brief-work');
      assert.equal(await work.getByRole('button').count(), 3);
      await work.getByRole('button', { name: zh ? /高优先级事件/ : /High-priority incidents/ }).waitFor();
      await work.getByText(zh ? '补采中 1' : 'Collecting evidence 1', { exact: false }).waitFor();
      await work.getByText(operator ? (zh ? '查看进度' : 'View progress') : (zh ? '审阅工单' : 'Review requests')).waitFor();
      await visible(zh ? '证据不足 1' : 'Incomplete 1');
      for (const width of [390, 768, 1080, 1440]) {
        await page.setViewportSize({ width, height: 970 });
        await noOverflow();
        assert(await work.evaluate(node => Array.from(node.children).every(
          button => button.scrollWidth <= button.clientWidth + 1,
        )));
      }
    }
  };
  try {
    await page.goto('http://wardfinch.test/');
    await page.locator('.language-switch').waitFor();
    assert.match(await page.title(), /WardFinch/);
    await page.locator('link[rel="icon"]').evaluate(async (icon) => {
      const image = new Image();
      image.src = icon.href;
      await image.decode();
    });
    await language('zh-CN');
    await visible('登录');
    await language('en-US');
    for (const lang of ['zh-CN', 'en-US']) {
      await language(lang);
      const help = page.locator('.auth-help summary');
      await help.focus();
      await help.press('Enter');
      await page.locator('.auth-help p').waitFor();
      await help.press('Enter');
      await help.evaluate((el) => el.blur());
      for (const width of [320, 390, 768, 1080, 1440]) {
        await page.setViewportSize({ width, height: 970 });
        await noOverflow();
        const mark = await page.locator('.auth-brand .brand-mark').evaluate(async (el) => {
          const image = new Image();
          image.src = getComputedStyle(el).backgroundImage.match(/url\("([^"]+)"\)/)[1];
          await image.decode();
          return { width: el.offsetWidth, height: el.offsetHeight, naturalWidth: image.naturalWidth };
        });
        assert.equal(mark.width, mark.height);
        if (width > 780) assert.equal(mark.naturalWidth, 1254);
        assert(width <= 780 ? mark.width <= 64 : mark.width >= 128);
        if (width === 390) await snapshot('login-mobile' + (lang === 'zh-CN' ? '-zh' : ''));
      }
      await snapshot('login' + (lang === 'zh-CN' ? '-zh' : ''));
    }
    const contrast = await page.locator('button[type="submit"]').evaluate((el) => {
      const styles = getComputedStyle(el);
      const luminance = (rgb) =>
        rgb
          .match(/[0-9]+/g)
          .slice(0, 3)
          .map((value) => Number(value) / 255)
          .map((x) => (x < 0.04045 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4)))
          .reduce((y, n, i) => y + n * [0.2126, 0.7152, 0.0722][i], 0);
      const dark = luminance(styles.color),
        light = luminance(styles.backgroundColor);
      return (light + 0.05) / (dark + 0.05);
    });
    assert(contrast >= 4.5, 'primary button contrast ' + contrast);
    console.log('login submit contrast', service, contrast.toFixed(2));
    await page.locator('input:not([type="password"])').first().fill('fixture');
    await page.locator('input[type="password"]').fill('local-test-placeholder');
    const deny = (path, status, detail) =>
      page.route('**' + path, (route) => route.fulfill({ status, json: { detail } }), { times: 1 });
    await deny('/api/auth/login', 401, 'private-auth-diagnostic');
    await page.locator('button[type="submit"]').click();
    await visible('Incorrect username or password.');
    await language('zh-CN');
    await visible('用户名或密码错误');
    assert(!(await page.locator('body').innerText()).includes('private-auth-diagnostic'));
    await language('en-US');
    await page.route(
      '**/api/auth/login',
      (route) => route.fulfill({ status: 200, body: 'private-proxy-diagnostic' }),
      { times: 1 },
    );
    await page.locator('button[type="submit"]').click();
    await visible('The sign-in service is unavailable.');
    assert(!(await page.locator('body').innerText()).includes('private-proxy-diagnostic'));
    await deny('/api/auth/login', 429, 'private-limit-diagnostic');
    await page.locator('button[type="submit"]').click();
    await visible('Too many sign-in attempts.');
    assert(!(await page.locator('body').innerText()).includes('private-limit-diagnostic'));
    await deny('/api/auth/login', 428, 'mfa_required');
    await page.locator('button[type="submit"]').click();
    const otp = page.locator('input[autocomplete="one-time-code"]');
    await otp.waitFor({ timeout: 3500 });
    await language('zh-CN');
    await visible('验证器动态码');
    await page.waitForTimeout(250);
    await snapshot('mfa-zh');
    await language('en-US');
    await visible('Authenticator code');
    await page.waitForTimeout(250);
    await snapshot('mfa');
    for (const width of [320, 390, 768, 1440]) {
      await page.setViewportSize({ width, height: 970 });
      await noOverflow();
    }
    await otp.fill('234567');
    const username = page.locator('input[autocomplete="username"]');
    await username.fill('another-fixture');
    await otp.waitFor({ state: 'detached', timeout: 2500 });
    assert(!(await page.locator('body').innerText()).includes('Enter a fresh code'));
    await username.fill('fixture');
    await deny('/api/auth/login', 428, 'mfa_required');
    await page.locator('button[type="submit"]').click();
    await otp.waitFor();
    assert.equal(await otp.inputValue(), '');
    await otp.fill('123456');
    await deny('/api/auth/login', 403, 'private-code-diagnostic');
    await page.locator('button[type="submit"]').click();
    await visible('The code is invalid or has already been used.');
    assert.equal(await otp.inputValue(), '');
    assert(!(await page.locator('body').innerText()).includes('private-code-diagnostic'));
    await otp.fill('345678');
    const submitted = page.waitForRequest('**/api/auth/login');
    await page.locator('button[type="submit"]').click();
    assert.equal((await submitted).postDataJSON().otp, '345678');
    await visible('Sign out');
    assert(await page.evaluate(() => !JSON.stringify([localStorage, sessionStorage]).includes('345678')));
    if (service === 'center') {
      await visible('Identity security');
      await inspectBrief();
      await snapshot('brief');
      await visible('Assets with timestamped authentication records in the last 30 min: 3');
      for (const width of [390, 768, 1080, 1440]) {
        await page.setViewportSize({ width, height: 970 });
        await noOverflow();
        if (width === 390) await snapshot('mobile');
      }
      await language('zh-CN');
      await visible('身份安全');
      await page.reload();
      await visible('身份安全');
      await snapshot('brief-zh');
      await language('en-US');
      await page.getByRole('button', { name: 'Open investigation', exact: true }).click();
      await visible('Authorized assets with failures');
      await visible('Independent checks');
      await visible('Observed 1 · Unchanged 1 · Unknown 1');
      await visible('Outside the time window');
      const checkDetails = page.locator('.login-checks details').first();
      await checkDetails.locator('summary').press('Enter');
      await visible('evt_' + '1'.repeat(60));
      await visible('evt_' + '5'.repeat(60));
      for (const width of [390, 768, 1080, 1440]) {
        await page.setViewportSize({ width, height: 970 });
        await noOverflow();
        assert(await checkDetails.evaluate(el => el.scrollWidth <= el.clientWidth + 1));
      }
      await checkDetails.locator('summary').press('Enter');
      await visible('Incident details · SSH password sign-in failed');
      await visible('Password authentication failed');
      await visible('Supporting evidence');
      await visible('Counterevidence');
      await visible('Approved on-call work');
      await visible('Confirm the duty roster');
      await visible('Recognized device');
      await visible('817 ms');
      await visible('102 tokens');
      const exportUrl = await page.getByRole('link', { name: 'Download bilingual report' }).getAttribute('href');
      assert.equal(
        exportUrl,
        '/api/incidents/inc_ssh_failed_password_gateway-01/investigation/export?revision=2&locale=both',
      );
      await page.setViewportSize({ width: 1440, height: 1350 });
      await page.waitForTimeout(450);
      await snapshot('review');
      await page.setViewportSize({ width: 390, height: 840 });
      await page.waitForTimeout(230);
      await noOverflow();
      const reportLink = page.getByRole('link', { name: 'Download bilingual report' });
      await reportLink.scrollIntoViewIfNeeded();
      const box = await reportLink.boundingBox();
      assert(box && box.x >= 0 && box.x + box.width <= 390);
      const [download] = await Promise.all([page.waitForEvent('download'), reportLink.click()]);
      assert.equal(download.suggestedFilename(), 'wardfinch-sign-in-r2-both.html');
      assert((await fs.promises.readFile(await download.path(), 'utf8')).includes('Sign-in investigation'));
      api.review.stale = true;
      await reportLink.click();
      await visible('Evidence has changed. Refresh');
      api.review.stale = false;
      await page.setViewportSize({ width: 1440, height: 970 });
      const ui = (await page.locator('body').innerText()).replace('简体中文', '');
      assert(!/[\p{Script=Han}]/u.test(ui), 'English review still contains Chinese: ' + ui.slice(0, 750));
      await page.locator('.ant-drawer-close').click();
      await page.getByRole('menuitem', { name: 'Reports', exact: true }).click();
      await page.getByRole('button', { name: 'View', exact: true }).click();
      await visible('English report');
      await page.locator('.ant-drawer-close').click();
      await language('zh-CN');
      await page.getByRole('button', { name: /查 *看/ }).click();
      await visible('中文报告');
      assert.equal(requests.filter((r) => /^GET \/api\/incidents\/inc_[^/]+$/.test(r)).length, 1);
      await page.locator('.ant-drawer-close').click();
      await page.getByRole('menuitem', { name: '事件与调查', exact: true }).click();
      await page.locator('.ant-table-tbody button').first().click();
      await visible('同批次授权资产');
      await visible('独立巡检');
      await visible('观察到 1 台 · 未变化 1 台 · 无法判断 1 台');
      await visible('超出时间窗口');
      await page.setViewportSize({ width: 1440, height: 1350 });
      await page.waitForTimeout(450);
      await snapshot('review-zh');
      await page.setViewportSize({ width: 1440, height: 970 });
      await page.locator('.risk-review-heading').click();
      await visible('最近复核记录');
      await page.getByRole('combobox', { name: '选择下一状态' }).press('Enter');
      await page
        .locator('.ant-select-dropdown:visible .ant-select-item-option-content')
        .filter({ hasText: '临时豁免' })
        .click();
      await visible('告警将保持打开');
      assert(await page.getByRole('button', { name: '记录复核' }).isDisabled());
      await page.locator('.risk-review input[type="checkbox"]').check();
      await page.waitForTimeout(300);
      await page.locator('.risk-review').scrollIntoViewIfNeeded();
      await snapshot('risk-zh');
      await language('en-US');
      await visible('Recent reviews');
      assert(await page.locator('.risk-review input[type="checkbox"]').isChecked());
      await visible('Temporary exception');
      await page.locator('.risk-review').scrollIntoViewIfNeeded();
      await snapshot('risk');
      for (const width of [390, 768, 1080, 1440]) {
        await page.setViewportSize({ width, height: 970 });
        await noOverflow();
      }
      await page.getByRole('button', { name: 'Record review', exact: true }).click();
      await visible('Risk review recorded');
      await page.locator('.ant-drawer-content').waitFor({ state: 'hidden' });
      await language('en-US');
      await visible('Sign out');
      await page.getByRole('button', { name: 'AI analysis', exact: true }).click();
      await visible('AI analysis in progress');
      assert(!(await page.locator('body').innerText()).includes('AI analysis completed'));
      assert(!(await page.locator('body').innerText()).includes('后台分析中'));
      await visible('This investigation has used all its model calls');
      await visible('Model calls 4/4');
      await snapshot('analysis');
      await language('zh-CN');
      await visible('本轮调查已用完模型调用额度');
      assert.equal(await page.locator('.top-alert.ant-alert-success').count(), 0);
      await snapshot('analysis-zh');
      await page.locator('.ant-drawer-close').click();
      await language('en-US');
      await visible('Sign out');
      await page.getByRole('menuitem', { name: 'Operations Brief', exact: true }).click();
      await page.getByRole('button', { name: 'View security coverage', exact: true }).click();
      await visible('Linux identity coverage');
      await visible('Records after the last checkpoint · 3');
      await visible('Last record of the previous batch missing');
      await page.waitForTimeout(450);
      await snapshot('coverage');
      await page.getByRole('button', { name: /Check continuity/ }).click();
      assert.equal(await page.locator('tr.ant-table-row').count(), 1);
      await visible('gateway-02');
      await noOverflow();
      await page.getByRole('button', { name: /Incomplete evidence/ }).click();
      assert.equal(await page.locator('tr.ant-table-row').count(), 1);
      await page.getByRole('button', { name: /All assets/ }).click();
      await page.getByPlaceholder('Filter by asset name or ID').fill('gateway-01');
      await page.getByRole('button', { name: 'Open investigation' }).click();
      await visible('Authorized assets with failures');
      await page.locator('.ant-drawer-close').click();
      await page.getByPlaceholder('Filter by asset name or ID').fill('');
      await language('zh-CN');
      await visible('Linux 身份安全覆盖');
      await visible('上次记录后新增 3 条');
      await visible('未找到上批日志的末条记录');
      await page.waitForTimeout(500);
      await snapshot('coverage-zh');
      await page.getByRole('tab', { name: '网络监听', exact: true }).click();
      await visible('Linux TCP 监听范围');
      await visible('全地址监听增加');
      await page.waitForTimeout(350);
      await snapshot('listeners-zh');
      await language('en-US');
      await visible('Linux TCP listener scope');
      await visible('More wildcard listeners');
      await snapshot('listeners');
      await page.getByRole('button', { name: /Changed hosts/ }).click();
      assert.equal(await page.locator('.listener-table tr.ant-table-row').count(), 2);
      await page.getByRole('button', { name: /All hosts/ }).click();
      for (const width of [390, 768, 1080, 1440]) {
        await page.setViewportSize({ width, height: 970 });
        await noOverflow();
      }
      await page.getByRole('row').filter({ hasText: 'build-01' }).getByRole('button', { name: 'Add inspection' }).click();
      await visible('Only aggregate TCP listener counts');
      const listenerModal = await page.locator('.ant-modal-content:visible').last().innerText();
      assert(listenerModal.includes('build-01') && listenerModal.includes('Linux TCP listener counts'));
      await page.locator('.ant-modal-close:visible').last().click();
      await language('zh-CN');
      await page.getByRole('tab', { name: '检测规则', exact: true }).click();
      await visible('内置检测规则 · 11 条');
      await page.waitForTimeout(400);
      await snapshot('rules-zh');
      await language('en-US');
      await visible('Built-in detection rules · 11');
      await visible('Scheduled on 5 of 6 applicable assets');
      assert.equal(await page.locator('.rule-table tr.ant-table-row').count(), 2);
      await snapshot('rules');
      await page.locator('.rule-groups button').filter({ hasText: 'Caddy' }).click();
      assert.equal(await page.locator('.rule-table tr.ant-table-row').count(), 5);
      await visible('No applicable assets');
      await page.locator('.rule-groups button').filter({ hasText: 'Nginx' }).click();
      assert.equal(await page.locator('.rule-table tr.ant-table-row').count(), 4);
      await page.getByRole('button', { name: 'Set up inspection', exact: true }).click();
      await visible('New inspection');
      assert((await page.locator('.ant-modal-content:visible').last().innerText()).includes('Nginx inspection'));
      await page.locator('.ant-modal-close:visible').last().click();
      for (const width of [390, 768, 1080, 1440]) {
        await page.setViewportSize({ width, height: 970 });
        await noOverflow();
      }
      await language('zh-CN');
      await page.getByRole('tab', { name: '主机基线', exact: true }).click();
      await visible('Linux 文件完整性');
      await page.waitForTimeout(300);
      await snapshot('baseline-zh');
      await language('en-US');
      await visible('Linux file integrity');
      await snapshot('baseline');
      const firstHost = page.locator('.baseline-table tr').filter({ hasText: 'gateway-01' });
      const unassigned = page.locator('.baseline-table tr').filter({ hasText: 'build-01' });
      await unassigned.getByRole('button', { name: 'Add file inspection' }).click();
      await visible('New inspection');
      const newJob = page.locator('.ant-modal-content:visible').last();
      assert((await newJob.innerText()).includes('build-01'));
      assert((await newJob.innerText()).includes('/etc/hosts'));
      await page.locator('.ant-modal-close:visible').last().click();
      for (const action of ['Review', 'Restore previous']) {
        await firstHost.getByRole('button', { name: action, exact: true }).click();
        const dialog = page.getByRole('dialog');
        await dialog.waitFor({ state: 'visible' });
        const ok = dialog.locator('.ant-btn-primary');
        assert(await ok.isDisabled());
        await dialog.getByRole('checkbox').check();
        assert(await ok.isEnabled());
        await ok.click();
        await visible('Baseline decision recorded');
        await page.waitForTimeout(300);
      }
      assert.equal(baseline.assets[0].version, 4);
      for (const width of [390, 768, 1080, 1440]) {
        await page.setViewportSize({ width, height: 970 });
        await noOverflow();
      }
      await page.getByRole('tab', { name: 'Identity security', exact: true }).click();
      await visible('Linux identity coverage');
      for (const width of [390, 768, 1080, 1440]) {
        await page.setViewportSize({ width, height: 970 });
        await page.waitForTimeout(230);
        await noOverflow();
      }
      assert.equal(await page.getByRole('menuitem').count(), 8);
      await page.getByRole('menuitem', { name: 'Settings', exact: true }).click();
      await page.getByRole('tab', { name: 'Agent runtime', exact: true }).click();
      await visible('Runtime stage and permissions');
      assert.equal(await page.locator('.top-alert.ant-alert-success').count(), 0);
      await visible('Roles eligible for registration');
      await visible('The stage prevents approval');
      await visible('4 model calls per session');
      await visible('New diagnoses use English');
      await page.waitForTimeout(300);
      await snapshot('runtime');
      await language('zh-CN');
      await visible('运行阶段与权限');
      await visible('新诊断使用英文');
      await page.waitForTimeout(230);
      await snapshot('runtime-zh');
      await language('en-US');
      for (const width of [390, 768, 1080, 1440]) {
        await page.setViewportSize({ width, height: 970 });
        await page.waitForTimeout(200);
        await noOverflow();
      }
      assert.equal(requests.filter((r) => r.startsWith('GET /api/agent/runtime/status')).length, 1);
      await page.getByRole('tab', { name: 'License', exact: true }).click();
      await deny('/api/license/heartbeat', 403, '云端已拒绝当前安装授权，已切换为只读。');
      await page.getByRole('button', { name: 'Send heartbeat', exact: true }).click();
      await visible('WardFinch Cloud denied the installation license. Center is now read-only.');
      await page.getByRole('tab', { name: 'Group alerts', exact: true }).click();
      await page.getByRole('combobox', { name: 'Delivery language for im_1' }).press('Enter');
      await page
        .locator('.ant-select-dropdown:visible .ant-select-item-option-content')
        .filter({ hasText: 'English' })
        .click();
      await page.waitForTimeout(450);
      assert.equal(channel.locale, 'en-US');
      await page.getByRole('button', { name: 'Add notification channel' }).click();
      const channelDialog = page.getByRole('dialog');
      const pick = async (provider) => {
        await channelDialog.locator('.ant-select').first().click();
        await page.locator('.ant-select-dropdown:visible .ant-select-item-option-content')
          .filter({ hasText: provider }).click();
      };
      await channelDialog.locator('#webhook_url').fill('unused-fixture-url');
      await channelDialog.locator('#signing_secret').fill('unused-fixture-signature');
      await pick('WeCom');
      assert.equal(await channelDialog.locator('#signing_secret').count(), 0);
      assert.equal(await channelDialog.locator('#webhook_url').inputValue(), '');
      await pick('Lark');
      assert.equal(await channelDialog.locator('#signing_secret').inputValue(), '');
      await pick('Telegram');
      assert.equal(await channelDialog.locator('#webhook_url').count(), 0);
      await page.setViewportSize({ width: 390, height: 900 });
      await language('zh-CN');
      await visible('机器人令牌');
      await noOverflow();
      const captureForm = async (name) => {
        if (output) await channelDialog.locator('.ant-modal-content').screenshot({
          path: path.join(output, 'center-notification-form' + name + '.png'), animations: 'disabled',
        });
      };
      await captureForm('-zh');
      await language('en-US');
      await visible('Bot token');
      await captureForm('');
      await noOverflow();
      await page.setViewportSize({ width: 1440, height: 970 });
      await channelDialog.locator('#telegram_bot_token').fill('12345678:' + 'X'.repeat(35));
      await channelDialog.locator('#telegram_chat_id').fill('-100000123');
      await channelDialog.getByRole('button', { name: 'Save', exact: true }).click();
      const telegram = page.locator('.reminder-row').filter({ hasText: 'im_2' });
      await telegram.waitFor();
      assert(!(await page.locator('body').innerText()).includes('-100000123'));
      const testButton = telegram.getByRole('button', { name: 'Send test' });
      await testButton.click();
      await visible('Test message sent');
      await telegram.getByRole('switch').click();
      await visible('Notifications paused for this channel');
      await telegram.getByText('Disabled', { exact: true }).waitFor();
      assert(await testButton.isDisabled());
      await telegram.getByRole('switch').click();
      await telegram.getByText('Enabled', { exact: true }).waitFor();
      assert(await testButton.isEnabled());
      for (const lang of ['zh-CN', 'en-US']) {
        await language(lang);
        await page.waitForTimeout(300);
        await snapshot('notifications' + (lang === 'zh-CN' ? '-zh' : ''));
        const historyName = lang === 'zh-CN' ? '投递记录' : 'Delivery history';
        const history = page.locator('.reminder-row').filter({ hasText: 'im_1' }).getByRole('button', { name: historyName });
        assert.equal(await history.count(), 1);
        if (lang === 'zh-CN') {
          await deny('/api/im/channels/im_1/deliveries', 503, 'private-queue-diagnostic');
          await history.click();
          await visible('无法加载投递记录');
          assert(!(await page.locator('body').innerText()).includes('private-queue-diagnostic'));
          await page.getByRole('dialog').getByRole('button', { name: '刷新' }).click();
        } else {
          await history.click();
        }
        await visible(lang === 'zh-CN' ? '已验证恢复' : 'Verified recovery');
        await visible(lang === 'zh-CN' ? '队列暂不可用' : 'Queue unavailable');
        await visible(lang === 'zh-CN' ? '尝试 4 次' : 'Attempts 4');
        assert.equal(await page.locator('.delivery-history li').count(), 4);
        for (const width of [360, 390, 768, 1080, 1440]) {
          await page.setViewportSize({ width, height: 970 });
          await page.waitForTimeout(160);
          await noOverflow();
          assert(await page.locator('.delivery-history').evaluate(node => node.scrollWidth <= node.clientWidth + 1));
          assert(await page.locator('.reminder-row').count() === 4);
        }
        await snapshot('deliveries' + (lang === 'zh-CN' ? '-zh' : ''));
        await page.keyboard.press('Escape');
        await page.getByRole('dialog').waitFor({ state: 'hidden' });
        await telegram.getByRole('button', { name: historyName }).click();
        await visible(lang === 'zh-CN' ? '暂无投递记录' : 'No deliveries yet');
        assert.equal(await page.locator('.delivery-history li').count(), 0);
        await page.keyboard.press('Escape');
        await page.getByRole('dialog').waitFor({ state: 'hidden' });
      }
      await page.getByRole('tab', { name: 'Email', exact: true }).click();
      await page.getByRole('combobox', { name: 'Delivery language for Weekly report' }).press('Enter');
      await page
        .locator('.ant-select-dropdown:visible .ant-select-item-option-content')
        .filter({ hasText: '简体中文' })
        .click();
      await page.getByRole('button', { name: 'Save notification policy' }).click();
      await page.waitForTimeout(500);
      assert.equal(api.policy.event_locales.weekly_report, 'zh-CN');

      await page.evaluate(() => { location.hash = 'incidents'; });
      await page.locator('.ant-menu-item-selected').filter({ hasText: 'Incidents' }).waitFor();
      assert.equal(new URL(page.url()).hash, '');

      // A notification opens the signed-in review screen. No decision is sent on navigation or preview.
      await page.clock.setFixedTime(new Date(now));
      const reviewHash = 'a'.repeat(64);
      await page.route('**/api/approvals', (route) => route.fulfill({ json: { items: [
        ...Array.from({ length: 12 }, (_, i) => ({
          approval_request_id: 'apr_done_' + i, status: 'approved', risk_level: 'R1',
        })), {
        approval_request_id: 'apr_ui', incident_id: 'inc_review', status: 'pending', risk_level: 'R1',
        playbook_id: 'nginx_reload', requested_by_user_id: 7, params: { asset_id: 'asset_17' },
        review_target: { hostname: 'edge-17', ip: '192.0.2.17', port: 22, asset_id: 'asset_17' },
        review_hash: reviewHash, evidence_revision: 4, review_expires_at: '2026-12-28T15:06:44Z',
      }] } }));
      await page.route('**/api/approvals/apr_ui/approve', (route) => {
        decisions.push([route.request().method(), route.request().headers()['if-match']]);
        return route.fulfill({ json: { status: 'queued' } });
      });
      await page.route('**/api/action-runs', (route) => route.fulfill({ json: { items: [
        ...Array.from({ length: 12 }, (_, i) => ({
          action_run_id: 'act_done_' + i, approval_request_id: 'apr_done_' + i, status: 'success',
        })), {
        action_run_id: 'act_ui', approval_request_id: 'apr_old', status: 'uncertain',
        verification_result: { status: 'not_verified', unconfirmed_phase: 'postcheck', execution_confirmed: true },
      }] } }));
      await page.route('**/api/action-runs/act_ui/reconcile', (route) => {
        reconciled.push(route.request().postDataJSON());
        return route.fulfill({ json: { status: 'success' } });
      });
      await page.goto('http://wardfinch.test/?notification=1#approvals');
      await page.getByRole('button', { name: 'Review request', exact: true }).click({ timeout: 5000 });
      const review = page.getByRole('dialog');
      const dismissReview = async () => {
        // Ant Design moves focus after its opening transition. Screenshots can finish it early.
        await review.and(page.locator(':focus-within')).waitFor();
        await page.keyboard.press('Escape');
        await review.waitFor({ state: 'hidden' });
      };
      await review.getByText('edge-17', { exact: false }).waitFor();
      await review.getByText('192.0.2.17', { exact: false }).waitFor();
      await review.getByText('Reload Nginx', { exact: true }).waitFor();
      const details = review.locator('details');
      assert.equal(await details.getByText(reviewHash).isVisible(), false);
      await noOverflow();
      const approvalImage = async (name) => {
        if (output) await review.locator('.ant-modal-content, .ant-modal-container').first().screenshot({
          path: path.join(output, 'center-' + name + '.png'), animations: 'disabled',
        });
      };
      await approvalImage('approval');
      await details.locator('summary').click();
      await details.getByText(reviewHash).waitFor();
      await details.locator('summary').click();
      await page.setViewportSize({ width: 390, height: 844 });
      await noOverflow();
      await approvalImage('approval-small');
      await dismissReview();
      await language('zh-CN');
      await page.getByRole('button', { name: '核对申请', exact: true }).click();
      await review.getByText('Nginx 重载', { exact: true }).waitFor();
      await noOverflow();
      await approvalImage('approval-small-zh');
      await page.setViewportSize({ width: 1440, height: 970 });
      await approvalImage('approval-zh');
      await dismissReview();
      await language('en-US');
      await page.getByRole('button', { name: 'Review request', exact: true }).click();
      assert.equal(decisions.length, 0);
      await review.getByRole('button', { name: 'Approve', exact: true }).click();
      await review.waitFor({ state: 'hidden' });
      assert.deepEqual(decisions, [['POST', '"' + reviewHash + '"']]);
      await page.getByRole('button', { name: 'Verify on site', exact: true }).click();
      await visible('The command succeeded');
      const confirmed = review.getByRole('button', { name: 'Confirm success' });
      assert(await confirmed.isDisabled());
      await review.getByRole('textbox').fill('Checked the running configuration on edge-17');
      await confirmed.click();
      await review.waitFor({ state: 'hidden' });
      assert.deepEqual(reconciled, [{ outcome: 'confirmed_success', note: 'Checked the running configuration on edge-17' }]);
    } else {
      await language('zh-CN');
      await visible('退出');
      await page.reload();
      await visible('退出');
      await language('en-US');
      await visible('Sign out');
      await snapshot('home');
      await deny('/api/cloud/dashboard', 503, 'private-service-diagnostic');
      await page.getByRole('button', { name: 'Refresh', exact: true }).click();
      await visible('WardFinch Cloud is temporarily unavailable');
      assert(!(await page.locator('body').innerText()).includes('private-service-diagnostic'));
      await deny('/api/cloud/dashboard', 409, '模型仍被默认设置或许可证授权引用，不能删除');
      await page.getByRole('button', { name: 'Refresh', exact: true }).click();
      await visible('Remove the model from defaults and license assignments');
      await page.getByRole('button', { name: 'Refresh', exact: true }).click();
      await page.getByRole('menuitem', { name: 'Releases', exact: true }).click();
      const cloudField = page.getByLabel('Cloud API address', { exact: true });
      const button = page.getByRole('button', { name: 'Copy installation command', exact: true });
      for (const value of [
        'http://unsafe.example.org',
        'https://example.org?k=private',
        'https://user:private@example.org',
        'https://example.org/other',
        'https://example.org:65536',
      ]) {
        await cloudField.fill(value);
        assert.equal(await button.isDisabled(), true, value);
        assert.equal(await page.locator('.install-command pre').count(), 0);
      }
      await cloudField.fill('https://cloud.example.test:8443/');
      await page.getByLabel('Public Center address (optional)').fill('https://center.example.test');
      assert.equal(await button.isEnabled(), true);
      const command = await page.locator('.install-command pre').innerText();
      assert(command.includes('verify --require-signed'));
      assert(
        command.includes(
          "check --cloud-url 'https://cloud.example.test:8443' --public-url 'https://center.example.test' --lang en-US",
        ),
      );
      assert(!command.includes('LICENSE_KEY'));
      if (output) fs.writeFileSync(path.join(output, 'installer-preview.txt'), command);
      const expectedCommand = (locale) =>
        fs
          .readFileSync(path.join(__dirname, '..', 'fixtures', `center-install-${locale}.txt`), 'utf8')
          .trim()
          .replace('@CHECKSUM@', 'ab'.repeat(32));
      const checksum = page.getByLabel('Publisher SHA-256 (optional)', { exact: true });
      for (const rejected of ['abcd', 'Q'.repeat(64), '0'.repeat(63) + "'", '0'.repeat(65)]) {
        await checksum.fill(rejected);
        assert.equal(await button.isEnabled(), false);
        assert.equal(await page.locator('.install-command pre').count(), 0);
      }
      await checksum.fill('AB'.repeat(32));
      const checked = await page.locator('.install-command pre').innerText();
      assert.equal(checked, expectedCommand('en-US'));
      assert(checked.indexOf('sha256sum') > 0 && checked.indexOf('sha256sum') < checked.indexOf('chmod'));
      assert(checked.indexOf('sha256sum') < checked.indexOf('verify --require-signed'));
      if (output) fs.writeFileSync(path.join(output, 'installer-checked.txt'), checked);
      await snapshot('install');
      await language('zh-CN');
      await visible('首次安装本地中心');
      const checkedZh = await page.locator('.install-command pre').innerText();
      assert(checkedZh.includes('--lang zh-CN'));
      assert.equal(checkedZh, expectedCommand('zh-CN'));
      if (output) fs.writeFileSync(path.join(output, 'installer-checked-zh.txt'), checkedZh);
      await snapshot('install-zh');
      await language('en-US');
      for (const width of [390, 768, 1080, 1440]) {
        await page.setViewportSize({ width, height: 970 });
        await noOverflow();
      }
    }
    if (service === 'center') {
      await page.getByRole('menuitem', { name: 'Approvals & actions', exact: true }).click();
      for (const name of ['Execution', 'Activity', 'Approvals']) {
        await page.getByRole('tab', { name, exact: true }).click();
      }
      await page.getByRole('menuitem', { name: 'Assets', exact: true }).click();
      await page.getByRole('tab', { name: 'Credentials', exact: true }).click();
      await page.getByRole('button', { name: 'Overview', exact: true }).click();
      const initial = structuredClone(brief);
      Object.assign(brief, {
        file_integrity: undefined,
        tcp_listeners: undefined,
        license_status: 'unlicensed',
        priority: null,
        identity_security: { window_minutes: 30, open_incidents: 0, recent_assets: 0 },
        open_incidents: 0,
        urgent_incidents: 0,
        pending_approvals: 0,
        investigations: undefined,
        activity: [],
        coverage: {
          assets: 0,
          scheduled: 0,
          jobs: 0,
          completed: 0,
          incomplete: 0,
          overdue: 0,
          waiting: 0,
          running: 0,
          next_at: null,
        },
      });
      await page.getByRole('menuitem', { name: 'Operations Brief', exact: true }).click();
      await visible('Step 1 of 3');
      assert.equal(await page.locator('.brief-work').count(), 0);
      await page.getByRole('button', { name: 'View license', exact: true }).click();
      brief.license_status = 'active';
      await page.getByRole('menuitem', { name: 'Operations Brief', exact: true }).click();
      await visible('Step 2 of 3');
      await snapshot('setup');
      await language('zh-CN');
      await visible('接入第一台主机');
      await snapshot('setup-zh');
      await language('en-US');
      await page.locator('.brief-setup button').click();
      brief.coverage.assets = 1;
      await page.getByRole('menuitem', { name: 'Operations Brief', exact: true }).click();
      await visible('Step 3 of 3');
      const completedRuns = api.dashboard.collection_summary;
      // Older servers may report 100 for an empty history. Treat the rate as unknown.
      api.dashboard.collection_summary = { total_runs: 0, success_runs: 0, failed_runs: 0, health_percent: 100 };
      await page.locator('.brief-setup button').click();
      await page.locator('.ant-statistic').filter({ hasText: 'Inspection success rate' }).getByText('Unknown').waitFor();
      await page.getByRole('button', { name: 'Overview', exact: true }).click();
      const rate = page.locator('.metric-card').filter({ hasText: 'Collection success rate' });
      await rate.getByText('Unknown', { exact: true }).waitFor();
      assert.equal(await rate.locator('small').count(), 0);
      assert((await rate.getAttribute('class')).includes('tone-neutral'));
      api.dashboard.collection_summary = completedRuns;
      brief.last_manual = { status: 'missing_logs', at: now, successful: 1, total: 1 };
      await page.getByRole('menuitem', { name: 'Operations Brief', exact: true }).click();
      await visible('Last manual inspection');
      await visible('Logs unavailable');
      await visible('Manual checks do not count toward scheduled coverage.');
      assert.equal(await page.locator('.brief-setup').count(), 0);
      await page.getByRole('button', { name: 'Inspections', exact: true }).first().click();
      delete brief.last_manual;
      brief.coverage = { ...brief.coverage, completed: 1, jobs: 1, scheduled: 1, next_at: initial.coverage.next_at };
      for (const [identity, message] of [
        [undefined, 'Sign-in risk is unknown'],
        [{ ...initial.identity_security, recent_assets: 0, open_incidents: 0, continuity_warnings: 0 },
          'Sign-in risk is unknown'],
        [{ ...initial.identity_security, recent_assets: 0, open_incidents: 0, applicable: 0, incomplete: 0, stale: 0,
          unassigned: 0, continuity_warnings: 0, not_applicable: 1 }, 'No Linux hosts in scope'],
      ]) {
        brief.identity_security = identity;
        await page.getByRole('menuitem', { name: 'Operations Brief', exact: true }).click();
        await visible(message);
        assert(!(await page.locator('.brief-sky h1').innerText()).includes('No pending actions'));
        await page.getByRole('button', { name: 'Inspections', exact: true }).first().click();
      }
      Object.assign(brief, {
        file_integrity: initial.file_integrity,
        coverage: { ...brief.coverage, completed: 1, jobs: 1, scheduled: 1 },
      });
      await page.getByRole('menuitem', { name: 'Operations Brief', exact: true }).click();
      await visible('Hosts with file changes to review');
      assert.equal(await page.locator('.brief-setup').count(), 0);
      await page.getByRole('button', { name: 'View host baselines', exact: true }).click();
      await visible('Linux file integrity');
      assert.equal(await page.getByRole('tab', { name: 'Host baselines' }).getAttribute('aria-selected'), 'true');
      Object.assign(brief, initial);
      await page.getByRole('menuitem', { name: 'Operations Brief', exact: true }).click();
      await page.locator('.brief-work').getByRole('button', { name: /Investigations in progress/ }).click();
      await visible('Authorized assets with failures');
      await page.locator('.ant-drawer-close').click();
      await page.getByRole('menuitem', { name: 'Operations Brief', exact: true }).click();
      await page.locator('.brief-work').getByRole('button', { name: /Review requests/ }).click();
      await visible('Approval requests');
      assert.equal(reconciled.length, 1);
      assert.equal(decisions.length, 1);
      await page.getByRole('menuitem', { name: 'Operations Brief', exact: true }).click();
      await page.getByRole('button', { name: 'View listener changes', exact: true }).click();
      await visible('Linux TCP listener scope');
      assert.equal(await page.getByRole('tab', { name: 'Network listeners' }).getAttribute('aria-selected'), 'true');
      brief.priority.evidence_revision += 1;
      await page.getByRole('menuitem', { name: 'Operations Brief', exact: true }).click();
      await page.getByRole('button', { name: 'Open investigation', exact: true }).click();
      await visible('has changed since the brief');
      assert.equal(await page.locator('.ant-drawer-open').count(), 0);
      delete brief.priority.incident_id;
      await page.getByRole('menuitem', { name: 'Operations Brief', exact: true }).click();
      await page.getByText('View incidents', { exact: true }).click();
      await visible('Incident list');
      assert.equal(await page.locator('.ant-drawer-open').count(), 0);
      api.user.role = 'operations_user';
      await page.reload();
      await visible('Identity security');
      await inspectBrief(true);
      await page.getByRole('button', { name: 'View security coverage', exact: true }).click();
      await page.getByRole('button', { name: 'Open investigation' }).click();
      await page.locator('.risk-review-heading').click();
      await visible('Only system administrators can record a decision.');
      await visible('Valid until');
      assert.equal(await page.locator('.risk-review .ant-select').count(), 0);
      await page.locator('.ant-drawer-close').click();
      await page.getByRole('tab', { name: 'Host baselines' }).click();
      await visible('Linux file integrity');
      assert.equal(await page.getByRole('button', { name: 'Restore previous' }).count(), 0);
      assert.equal(await page.getByRole('button', { name: 'Review', exact: true }).count(), 0);
      await page.getByRole('menuitem', { name: 'Settings', exact: true }).click();
      await page.waitForTimeout(350);
      assert.equal(await page.getByRole('button', { name: 'Delivery history' }).count(), 0);
      for (const name of ['Messaging', 'Notifications', 'Group alerts', 'Users', 'Configuration', 'Agent runtime'])
        assert.equal(await page.getByRole('tab', { name, exact: true }).count(), 0);
    }
    const subjects =
      service === 'center'
        ? [
            'Overview',
            'Assets',
            'Inspections',
            'Credentials',
            'Approvals',
            'Execution',
            'Activity',
            'Messaging',
            'License',
            'Users',
          ]
        : ['Customers & partners', 'Licenses', 'Installations', 'Releases', 'Cloud Audit'];
    for (const subject of subjects) {
      const item = page.getByRole('menuitem', { name: subject, exact: true });
      if (!(await item.count())) continue;
      await item.click();
      await page.waitForTimeout(200);
      const text = (await page.locator('body').innerText()).replace('简体中文', '');
      assert(!/[\p{Script=Han}]/u.test(text), 'untranslated label on ' + service + ' ' + subject);
      if (errors.length) throw Error('Failed ' + subject);
    }
    assert.deepEqual(
      requests.filter((r) => !r.startsWith('GET ')),
      service === 'center'
        ? [
            'POST /api/auth/login',
            'POST /api/incidents/inc_ssh_failed_password_gateway-01/risk-reviews',
            'POST /api/incidents/inc_ssh_failed_password_gateway-01/analyze',
            'POST /api/security/baselines/gateway-01',
            'POST /api/security/baselines/gateway-01',
            'PUT /api/im/channels/im_1/locale',
            'POST /api/im/channels',
            'POST /api/im/channels/im_2/test',
            'PUT /api/im/channels/im_2/enabled',
            'PUT /api/im/channels/im_2/enabled',
            'PUT /api/notification-policies',
          ]
        : ['POST /api/auth/login'],
    );
    assert.deepEqual(errors, []);
    console.log(service, 'passed', requests.length, 'requests');
  } catch (e) {
    console.log(
      service,
      errors,
      await page
        .locator('body')
        .innerText()
        .then((s) => s.slice(0, 400)),
      requests.slice(-6),
    );
    await snapshot('failed');
    throw e;
  } finally {
    await page.close();
  }
}
async function testSignedOutReminder(browser, destination, label) {
  const page = await browser.newPage({
    locale: 'en-US', viewport: { width: 1280, height: 880 }, serviceWorkers: 'block',
  });
  try {
    const { requests, errors } = await mockServices(page, 'center');
    await page.goto('http://wardfinch.test/#' + destination);
    await page.locator('.language-switch').selectOption('en-US');
    await page.locator('input:not([type="password"])').first().fill('fixture');
    assert.equal(new URL(page.url()).hash, '#' + destination);
    assert(!requests.some(r => /\/api\/(incidents|approvals)/.test(r)));
    await page.locator('input[type="password"]').fill('local-test-placeholder');
    await page.locator('button[type="submit"]').click();
    await page.locator('.ant-menu-item-selected').filter({ hasText: label }).waitFor();
    assert.equal(new URL(page.url()).hash, '');
    assert.deepEqual(requests.filter(r => !r.startsWith('GET ')), ['POST /api/auth/login']);
    assert.deepEqual(errors, []);
  } finally {
    await page.close();
  }
}

(async () => {
  const browser = await chromium.launch({
    headless: true,
    ...(process.env.CHROME_BIN ? { executablePath: process.env.CHROME_BIN } : { channel: 'chrome' }),
    chromiumSandbox: true,
  });
  try {
    await require('./preview.cjs')(browser);
    await require('./inspection.cjs')(browser);
    await testSignedOutReminder(browser, 'incidents', 'Incidents');
    await testSignedOutReminder(browser, 'approvals', 'Approvals');
    console.log('Both reminders require sign-in and open without a decision');
    for (const service of ['center', 'cloud']) await test(browser, service);
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
