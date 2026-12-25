'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { ConfigStore } = require('../src/config/store');
const { AppUpdater, isNewerVersion, pickWindowsInstallerAsset } = require('../src/system/updater');

describe('AppUpdater (GitHub Releases Check & Download)', () => {
  let mockServer;
  let mockPort;
  let tmpDir;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'netshield-updater-test-'));
    const fakeInstallerBytes = Buffer.alloc(4096, 0x4d); // Fake .exe payload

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
                url: `http://127.0.0.1:${mockPort}/download/win64`,
                browser_download_url: `http://127.0.0.1:${mockPort}/download/win64`,
              },
              {
                id: 102,
                name: 'NetShield-DNS-Setup-1.2.0-win86.exe',
                size: fakeInstallerBytes.length,
                url: `http://127.0.0.1:${mockPort}/download/win86`,
                browser_download_url: `http://127.0.0.1:${mockPort}/download/win86`,
              },
            ],
          })
        );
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

  it('checks for updates and downloads installer with progress', async () => {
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

    // Cleanup downloaded temp file
    try {
      fs.unlinkSync(state2.downloadedPath);
    } catch {
      // ignore
    }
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
