'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { ConfigStore } = require('../src/config/store');
const { SetupServer } = require('../src/web/setupServer');

describe('SetupServer (Mobile QR Setup & Verification Helper)', () => {
  let tmpDir;
  let store;
  let setupServer;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'netshield-setup-test-'));
    store = new ConfigStore(tmpDir);
    store.update({ protectionEnabled: true, wifiShareEnabled: true });

    const mockDnsServer = {
      port: 53,
      hasRecentQueriesFrom: (ip) => ip === '127.0.0.1',
    };

    setupServer = new SetupServer({
      store,
      dnsServer: mockDnsServer,
      getNetworkContext: () => ({ primaryIp: '192.168.1.55', ssid: 'HomeWiFi-5G' }),
    });
    await setupServer.start(0);
  });

  after(async () => {
    await setupServer.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('serves the mobile setup HTML page with detected Wi-Fi IP and SSID', async () => {
    const res = await fetch(`http://127.0.0.1:${setupServer.port}/`);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.ok(html.includes('192.168.1.55'));
    assert.ok(html.includes('HomeWiFi-5G'));
    assert.ok(html.includes('iPhone / iPad'));
    assert.ok(html.includes('Android'));
  });

  it('responds to /api/ping with CORS header and /api/check with client status', async () => {
    const pingRes = await fetch(`http://127.0.0.1:${setupServer.port}/api/ping`);
    assert.equal(pingRes.status, 200);
    assert.equal(pingRes.headers.get('access-control-allow-origin'), '*');
    const pingJson = await pingRes.json();
    assert.equal(pingJson.ok, true);

    const checkRes = await fetch(`http://127.0.0.1:${setupServer.port}/api/check`);
    assert.equal(checkRes.status, 200);
    const checkJson = await checkRes.json();
    assert.equal(checkJson.ok, true);
    assert.equal(checkJson.seenByDns, true);
    assert.equal(checkJson.protectionEnabled, true);
    assert.equal(checkJson.serverLanIp, '192.168.1.55');
  });

  it('serves local bundled Google Sans font CSS and woff2 files cleanly', async () => {
    const cssRes = await fetch(`http://127.0.0.1:${setupServer.port}/fonts.css`);
    assert.equal(cssRes.status, 200);
    const cssText = await cssRes.text();
    assert.ok(cssText.includes("font-family: 'Google Sans'"));
    const match = cssText.match(/url\((\/fonts\/[^)]+\.woff2)\)/);
    assert.ok(match && match[1]);

    const woffRes = await fetch(`http://127.0.0.1:${setupServer.port}${match[1]}`);
    assert.equal(woffRes.status, 200);
    const bytes = new Uint8Array(await woffRes.arrayBuffer());
    assert.ok(bytes.length > 1000);
  });
});
