'use strict';

// Run with Node, Playwright and a local Chrome. All requests are fulfilled in
// memory so this never contacts a running management console.
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../..');
const origin = 'http://127.0.0.1:51234';
const widths = [1964, 1440, 1152, 1024, 940, 768, 720, 390, 320];
const longName = 'A'.repeat(92);
const stamp = '2026-11-19T00:13:58Z';
const devices = [{ id: '1', name: 'Office laptop', enabled: true, publicIdentity: 'a'.repeat(64), groupIds: ['family'] }];
const shares = [
  { id: 'media', name: 'Media', localPath: 'D:\\Archive\\Media', kind: 'filesystem', enabled: true },
  { id: 'studio', name: longName, localPath: 'D:\\' + longName, kind: 'filesystem', enabled: false },
  { id: 'video', name: 'Studio video', host: 'video.lan', port: 9000, kind: 'network', protocol: 1, enabled: true }
];
const state = {
  serverName: 'Archive', serverId: 'b'.repeat(64), filePort: 7443, linkHost: 'archive.lan',
  inviteOnly: true, folderIdLength: 8, devices, shares, offers: [], pendingDevices: [],
  groups: [{ id: 'family', name: 'Family' }, { id: 'long', name: longName }],
  rules: [{ groupId: 'long', shareId: 'studio' }], permissions: [],
  activity: [{ time: stamp, actor: longName, fingerprint: devices[0].publicIdentity, action: 'Read',
    target: '/Archive/' + longName, result: 'OK' }],
  invites: ['Family', 'Weekend', 'Expired', longName].map((name, i) => ({
    id: String(i), name, createdUtc: stamp, uses: i ? 1 : 5, maxUses: i === 1 ? 1 : null,
    expiresUtc: i === 2 ? stamp : null, groupIds: [i === 3 ? 'long' : 'family'], revoked: i === 3
  }))
};
const traffic = { readBytes: '0', writeBytes: '0', samples: [] };
const replies = {
  '/api/session': { authenticated: true, cryptoSupported: true, name: 'Operator', csrfToken: 'fixture', version: 'test' },
  '/api/state': state,
  '/api/share-directory': { shares, offers: [] },
  '/api/transfers': { aggregate: traffic, devices: devices.map(d => ({ ...d, traffic })), connectedIds: ['1'], vpns: [] }
};

async function check(page) {
  const faults = [];
  page.on('pageerror', err => faults.push(err.message));
  await page.route('**/*', route => {
    const { origin: host, pathname } = new URL(route.request().url());
    if (host === origin && route.request().method() === 'GET') {
      if (Object.hasOwn(replies, pathname)) return route.fulfill({json: replies[pathname]});
      const file = path.basename(pathname) || 'index.html';
      for (const folder of ['BijouShare.Server/wwwroot', 'Shared/Web']) {
        const asset = path.join(root, folder, file);
        if (fs.existsSync(asset)) return route.fulfill({path: asset});
      }
    }
    faults.push('Unexpected request ' + pathname);
    return route.abort();
  });
  await page.goto(origin + '/#invites');
  await page.waitForSelector('[data-invite-id]');
  await page.evaluate(() => document.fonts.ready);
  for (const [name, selector] of [['invites', '#invite-directory'], ['shares', '#share-directory'], ['overview', '.recent-events']]) {
    await page.evaluate(tab => { location.hash = tab; }, name);
    const directory = page.locator(selector);
    await directory.waitFor();
    for (const width of widths) {
      await page.setViewportSize({width, height: 720});
      const issues = await directory.evaluate(host => {
        const failures = [];
        if (document.documentElement.scrollWidth > innerWidth) failures.push('page overflow');
        for (const el of host.querySelectorAll('.table-wrap, tbody td, tbody button')) {
          if (el.scrollWidth > el.clientWidth + 1) failures.push('clipped ' + el.outerHTML.slice(0, 48));
        }
        for (const button of host.querySelectorAll('tbody button, tbody .ui-badge')) {
          if (!button.textContent.trim()) continue;
          // Element bounds alone miss the case where a button becomes a tower of letters.
          const text = document.createRange();
          text.selectNodeContents(button);
          if (text.getClientRects().length !== 1) failures.push('split action ' + button.textContent);
        }
        return failures;
      });
      assert.deepEqual(issues, [], name + ' at ' + width + 'px: ' + issues.join(', '));
    }
    if (name === 'invites') {
      assert.deepEqual(await directory.locator('tbody button').allTextContents(), ['Revoke', 'Remove', 'Revoke', 'Remove']);
      await page.fill('#invite-search', 'missing');
      await page.locator('#no-invites button').click();
      assert.equal(await directory.locator('tbody tr:visible').count(), 4);
      for (const [index, title] of ['Revoke invite?', 'Remove used-up invite?', 'Revoke invite?', 'Remove revoked invite?'].entries()) {
        await directory.locator('tbody button').nth(index).click();
        await page.locator('#confirmation[open]').waitFor();
        assert.equal(await page.locator('#confirmation-title').textContent(), title);
        assert.equal(await page.locator('#confirmation-name').textContent(), state.invites[index].name);
        await page.click('#cancel-deletion');
      }
      await page.click('[data-new="invites"]');
      const editor = page.locator('#editor');
      for (const [width, height] of [[320, 568], [1024, 480]]) {
        await page.setViewportSize({width, height});
        const visible = await editor.evaluate(el => {
          const save = el.querySelector('[type="submit"]').getBoundingClientRect();
          return el.scrollWidth <= el.clientWidth && save.top > 0 && save.bottom <= innerHeight &&
            el.getBoundingClientRect().bottom >= save.bottom;
        });
        assert.ok(visible, 'Invite actions visible at ' + width + '×' + height);
      }
      await page.click('#cancel-editor');
    }
  }
  assert.deepEqual(faults, []);
}

(async () => {
  const browser = await chromium.launch({channel: 'chrome'});
  try {
    const page = await browser.newPage({locale: 'en-US'});
    page.setDefaultTimeout(5000);
    await check(page);
    console.log('Invites, shares and recent activity passed at ' + widths.length + ' widths.');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
