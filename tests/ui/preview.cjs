const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

module.exports = async function reviewPreview(browser) {
  const page = await browser.newPage({ viewport: { width: 1440, height: 1050 }, serviceWorkers: 'block' });
  const external = [];
  const errors = [];
  page.setDefaultTimeout(5000);
  page.on('pageerror', (error) => errors.push(error.message));
  await page.route(/^https?:/, (route) => {
    external.push(route.request().url());
    return route.abort();
  });
  const kit = process.env.WARDFINCH_DESIGN_KIT;
  const installer = process.env.WARDFINCH_BUNDLE_DOCS;
  const manuals = ['quick-start', 'host-inspections', 'security-updates'];
  const guides = installer ? manuals : ['design-review', 'architecture-review', 'implementation-plan', ...manuals];
  assert(!(kit && installer));
  const file = pathToFileURL(
    kit ? path.resolve(kit, 'index.html') : path.resolve(installer || path.join(__dirname, '../../docs'), 'wardfinch-preview.html'),
  ).href;
  const image = page.locator('#screen');
  const screenshot = async (name) => {
    if (process.env.WARDFINCH_SCREENSHOTS) {
      await page.screenshot({ path: path.join(process.env.WARDFINCH_SCREENSHOTS, name + '.png'), fullPage: true });
    }
  };
  try {
    await page.goto(file);
    assert.equal(await page.locator('html').getAttribute('lang'), 'zh-CN');
    const scenes = page.locator('#sections a');
    const count = await scenes.count();
    assert.equal(count, 20);
    for (const locale of ['zh-CN', 'en-US']) {
      await page.locator('#language').selectOption(locale);
      assert.equal(await page.locator('html').getAttribute('lang'), locale);
      assert.equal(await page.locator('footer a[data-guide]').count(), guides.length);
      for (const name of guides) {
        const link = page.locator(`footer [data-guide="${name}"]`);
        assert.equal(await link.getAttribute('href'), `${locale}/${name}.${kit ? 'html' : 'md'}`);
      }
      for (let i = 0; i < count; i++) {
        await scenes.nth(i).click();
        await image.evaluate((item) => item.decode());
        const current = await image.getAttribute('src');
        const scene = new URL(page.url()).hash.split('/').at(-1);
        assert(current.endsWith('/wardfinch-' + scene + (scene === 'sign-in-report' ? '' : '-' + locale) + '.png'));
        assert(current.endsWith('-' + locale + '.png') || current.endsWith('sign-in-report.png'));
        assert(await page.locator('h1').textContent());
        assert.equal(await page.locator('#sections [aria-current="page"]').count(), 1);
        if (i === 0) await screenshot('preview-' + locale);
      }
    }
    await page.goto(file + '#en-US/listeners');
    await page.getByRole('heading', { name: 'Network listeners', exact: true }).waitFor();
    await page.locator('#zoom').click();
    assert(await page.locator('dialog').isVisible());
    await page.keyboard.press('Escape');
    assert(!(await page.locator('dialog').isVisible()));
    await page.locator('h1').click();
    await page.keyboard.press('ArrowRight');
    await page.waitForURL(file + '#en-US/rules');
    await page.keyboard.press('ArrowLeft');
    await page.getByRole('heading', { name: 'Network listeners', exact: true }).waitFor();
    for (const width of [320, 390, 768, 1080, 1440]) {
      await page.setViewportSize({ width, height: 900 });
      for (const locale of ['en-US', 'zh-CN']) {
        await page.locator('#language').selectOption(locale);
        await image.evaluate((item) => item.decode());
        assert(await page.evaluate(() => document.body.scrollWidth <= innerWidth + 1));
        if (width === 390) {
          await page.locator('#choose').selectOption('review');
          await screenshot('preview-small-' + locale);
        }
      }
    }
    if (installer) {
      assert.equal(await page.locator('.mark').count(), 0);
      assert.deepEqual(external, []);
      assert.deepEqual(errors, []);
      console.log('Packaged offline tour passed in two languages with 20 views');
      return;
    }
    await page.locator('header .mark').click();
    await page.waitForURL('**/brand/preview.html');
    await page.locator('img').evaluateAll((items) => Promise.all(items.map((item) => item.decode())));
    for (const width of [320, 390, 768, 1440]) {
      await page.setViewportSize({ width, height: 900 });
      assert(await page.evaluate(() => document.body.scrollWidth <= innerWidth + 1), 'brand sheet ' + width);
      if (width === 390 || width === 1440) await screenshot('brand-' + width);
    }
    // A file: URL can open in a tab instead of dispatching a download event.
    // Verify the linked originals decode, including assets without a thumbnail.
    await page.locator('a[download]').evaluateAll((links) =>
      Promise.all(
        links.map((link) => {
          const original = new Image();
          original.src = link.href;
          return original.decode();
        }),
      ),
    );
    if (kit) {
      for (const locale of ['zh-CN', 'en-US']) {
        for (const name of guides) {
          await page.goto(file + '#' + locale + '/brief');
          await page.locator(`footer [data-guide="${name}"]`).click();
          await page.waitForURL(`**/${locale}/${name}.html`);
          assert.equal(await page.locator('html').getAttribute('lang'), locale);
          await page.locator('img').evaluateAll((items) => Promise.all(items.map((item) => item.decode())));
          assert.equal(await page.locator('main nav a').count(), await page.locator('article h2').count());
          assert.equal(await page.locator('article h1').count(), 1);
          if (name === 'design-review') assert.equal(await page.locator('.flow li').count(), 5);
          for (const width of [320, 390, 768, 1080, 1440]) {
            await page.setViewportSize({ width, height: 900 });
            assert(await page.evaluate(() => document.body.scrollWidth <= innerWidth + 1), name + ' ' + width);
          }
          await page.locator('header a').first().click();
          await page.waitForURL(file + '#' + locale + '/brief');
        }
      }
    }
    assert.deepEqual(external, []);
    assert.deepEqual(errors, []);
    console.log('Offline design preview passed in two languages with 20 views');
  } finally {
    await page.close();
  }
};
