'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { ConfigStore } = require('../src/config/store');
const { AppUpdater, isNewerVersion, pickWindowsInstallerAsset } = require('../src/system/updater');

describe('AppUpdater (GitHub Releases Check, Download Verification & Installer Launch)', () => {
  let mockServer;
  let mockPort;
  let tmpDir;
  let lastSignedReqHeaders = null;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'netshield-updater-test-'));
    // Valid Windows PE magic header ('MZ') + payload
    const fakeInstallerBytes = Buffer.alloc(4096, 0x00);
    fakeInstallerBytes[0] = 0x4d; // 'M'
    fakeInstallerBytes[1] = 0x5a; // 'Z'

    const badHtmlPayload = Buffer.from('<html><body>Error 502 Bad Gateway</body></html>', 'utf8');

    mockServer = http.createServer((req, res) => {
      if (req.url === '/repos/huythuanmkt/NetShield/releases/latest') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            tag_name: 'v1.2.0',
            name: 'NetShield DNS v1.2.0',
            body: '- Cải thiện tốc độ lọc DNS\n- Sửa lỗi nhỏ',
            published_at: '2026-12-25T10:00:00Z',
            html_url: 'https://github.com/huythuanmkt/NetShield/releases/tag/v1.2.0',
            assets: [
              {
                id: 101,
                name: 'NetShield-DNS-Setup-1.2.0-win64.exe',
                size: fakeInstallerBytes.length,
                url: `http://127.0.0.1:${mockPort}/api-asset/win64`,
                browser_download_url: `http://127.0.0.1:${mockPort}/download/win64`,
              },
              {
                id: 102,
                name: 'NetShield-DNS-Setup-1.2.0-win86.exe',
                size: fakeInstallerBytes.length,
                url: `http://127.0.0.1:${mockPort}/api-asset/win86`,
                browser_download_url: `http://127.0.0.1:${mockPort}/download/win86`,
              },
            ],
          })
        );
        return;
      }

      if (req.url === '/api-asset/win64' || req.url === '/api-asset/win86') {
        res.writeHead(302, {
          Location: `http://127.0.0.1:${mockPort}/signed-blob/win`,
        });
        res.end();
        return;
      }

      if (req.url === '/signed-blob/win') {
        lastSignedReqHeaders = { ...req.headers };
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(fakeInstallerBytes.length),
        });
        res.end(fakeInstallerBytes);
        return;
      }

      if (req.url === '/download/win64' || req.url === '/download/win86') {
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(fakeInstallerBytes.length),
        });
        res.end(fakeInstallerBytes);
        return;
      }

      if (req.url === '/download/corrupt-html') {
        res.writeHead(200, {
          'Content-Type': 'text/html',
          'Content-Length': String(badHtmlPayload.length),
        });
        res.end(badHtmlPayload);
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise((r) => mockServer.listen(0, '127.0.0.1', r));
    mockPort = mockServer.address().port;
  });

  after(async () => {
    await new Promise((r) => mockServer.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('compares SemVer versions accurately', () => {
    assert.equal(isNewerVersion('1.1.0', '1.0.0'), true);
    assert.equal(isNewerVersion('v2.0.0', '1.9.9'), true);
    assert.equal(isNewerVersion('1.0.1', '1.0.0'), true);
    assert.equal(isNewerVersion('1.0.0', '1.0.0'), false);
    assert.equal(isNewerVersion('0.9.9', '1.0.0'), false);
  });

  it('selects win64 or win86 installer matching architecture and ignores portable files', () => {
    const assets = [
      { name: 'NetShield-DNS-Portable-1.0.0.exe' },
      { name: 'NetShield-DNS-Setup-1.0.0-win64.exe' },
      { name: 'NetShield-DNS-Setup-1.0.0-win86.exe' },
    ];
    assert.equal(pickWindowsInstallerAsset(assets, 'x64').name, 'NetShield-DNS-Setup-1.0.0-win64.exe');
    assert.equal(pickWindowsInstallerAsset(assets, 'ia32').name, 'NetShield-DNS-Setup-1.0.0-win86.exe');
  });

  it('checks for updates, verifies MZ header, downloads cleanly, and launches via openPath', async () => {
    const store = new ConfigStore(tmpDir);
    const updater = new AppUpdater({
      currentVersion: '1.0.0',
      store,
      apiBase: `http://127.0.0.1:${mockPort}`,
    });

    const state1 = await updater.checkForUpdates();
    assert.equal(state1.status, 'available');
    assert.equal(state1.latestVersion, '1.2.0');
    assert.ok(state1.asset && state1.asset.name.includes('Setup-1.2.0'));

    const state2 = await updater.downloadUpdate();
    assert.equal(state2.status, 'downloaded');
    assert.equal(state2.progress.percent, 100);
    assert.ok(state2.downloadedPath && fs.existsSync(state2.downloadedPath));

    let openedPath = null;
    const launchRes = await updater.launchInstaller({
      openPath: async (p) => {
        openedPath = p;
        return '';
      },
    });
    assert.equal(launchRes.ok, true);
    assert.equal(launchRes.method, 'shell.openPath');
    assert.equal(openedPath, state2.downloadedPath);

    // Cleanup downloaded temp file
    try {
      fs.unlinkSync(state2.downloadedPath);
    } catch {
      // ignore
    }
  });

  it('strips Authorization header on private repo 302 asset redirect', async () => {
    lastSignedReqHeaders = null;
    const store = new ConfigStore(tmpDir);
    store.update({ githubToken: 'ghp_test_token_12345' });
    const updater = new AppUpdater({
      currentVersion: '1.0.0',
      store,
      apiBase: `http://127.0.0.1:${mockPort}`,
    });

    await updater.checkForUpdates();
    const st = await updater.downloadUpdate();
    assert.equal(st.status, 'downloaded');
    assert.ok(lastSignedReqHeaders);
    assert.equal(lastSignedReqHeaders.authorization, undefined);

    try {
      fs.unlinkSync(st.downloadedPath);
    } catch {
      // ignore
    }
    store.update({ githubToken: '' });
  });

  it('rejects non-MZ corrupt downloads instead of marking them downloaded', async () => {
    const store = new ConfigStore(tmpDir);
    const updater = new AppUpdater({
      currentVersion: '1.0.0',
      store,
      apiBase: `http://127.0.0.1:${mockPort}`,
    });
    updater.state.status = 'available';
    updater.state.asset = {
      id: 999,
      name: 'NetShield-DNS-Setup-9.9.9-win64.exe',
      size: 46,
      apiUrl: `http://127.0.0.1:${mockPort}/download/corrupt-html`,
      browserUrl: `http://127.0.0.1:${mockPort}/download/corrupt-html`,
    };

    const st = await updater.downloadUpdate();
    assert.equal(st.status, 'error');
    assert.match(st.error, /không phải trình cài đặt Windows hợp lệ/i);
  });

  it('launches valid Windows binary cleanly via non-detached PowerShell fallback', async () => {
    if (process.platform !== 'win32') return;
    const store = new ConfigStore(tmpDir);
    const updater = new AppUpdater({ currentVersion: '1.0.0', store });
    // Use standard headless Windows binary where.exe so no GUI pops up during automated test
    updater.state.downloadedPath = 'C:\\Windows\\System32\\where.exe';

    const res = await updater.launchInstaller();
    assert.equal(res.ok, true);
    assert.equal(res.method, 'powershell');
    assert.ok(Number.isInteger(res.pid) && res.pid > 0);
  });

  it('reports up-to-date when current version matches latest GitHub release', async () => {
    const store = new ConfigStore(tmpDir);
    const updater = new AppUpdater({
      currentVersion: '1.2.0',
      store,
      apiBase: `http://127.0.0.1:${mockPort}`,
    });

    const state = await updater.checkForUpdates();
    assert.equal(state.status, 'up-to-date');
  });
});
