'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { ConfigStore } = require('../src/config/store');
const { TelegramController } = require('../src/system/telegramBot');
const { getPublicServiceCatalog } = require('../src/dns/serviceCatalog');

describe('TelegramController (Pairing, Auth, Commands, Inline Callbacks & Alerts)', () => {
  let mockApi;
  let mockPort;
  let sentRequests = [];
  let tmpDir;
  let store;
  let bot;
  let mockState;
  let actionCalls = [];

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'netshield-tg-test-'));

    mockApi = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        const parsed = body ? JSON.parse(body) : null;
        const method = req.url.split('/').pop();
        sentRequests.push({ method, body: parsed });

        if (method === 'getMe') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, result: { id: 999, username: 'NetShieldTestBot', first_name: 'NetShield' } }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, result: { message_id: 42 } }));
      });
    });
    await new Promise((r) => mockApi.listen(0, '127.0.0.1', r));
    mockPort = mockApi.address().port;

    store = new ConfigStore(tmpDir);
    store.update({
      telegram: {
        enabled: true,
        botToken: '12345:TEST_TOKEN',
        allowedUsers: [],
        notifyPhishing: true,
        notifyIpChange: true,
        notifyNewDevice: true,
      },
    });

    mockState = {
      config: {
        protectionEnabled: true,
        wifiShareEnabled: true,
        globalBlockedServices: ['phishing'],
        safeSearchEnabled: false,
        deviceRules: {},
      },
      serviceCatalog: getPublicServiceCatalog(),
      pausedUntil: null,
      network: { primaryIp: '192.168.1.5' },
      dashboard: {
        status: { running: true, cache: { size: 50, hits: 30, misses: 20 } },
        sessionStats: { totalQueries: 100, blockedQueries: 25 },
        lifetimeStats: { totalQueries: 500, blockedQueries: 120 },
        filterSummary: { totalBlockedRules: 150000 },
        topBlocked: [{ domain: 'ads.tiktok.com', count: 12 }],
        devices: [
          { ip: '127.0.0.1', name: 'Máy tính này (PC)', isLocal: true, totalQueries: 60, blockedQueries: 15, bypassed: false, active: true, rule: null },
          { ip: '192.168.1.42', name: 'iPhone 15 Pro', isLocal: false, vendor: 'Apple', totalQueries: 40, blockedQueries: 10, bypassed: false, active: true, rule: null },
        ],
      },
    };

    const actions = {
      getSnapshot: async () => mockState,
      setProtection: async (on) => {
        actionCalls.push(['setProtection', on]);
        mockState.config.protectionEnabled = on;
        return mockState;
      },
      pauseFor: async (mins) => {
        actionCalls.push(['pauseFor', mins]);
        mockState.pausedUntil = Date.now() + mins * 60000;
        return mockState;
      },
      resumePause: async () => {
        actionCalls.push(['resumePause']);
        mockState.pausedUntil = null;
        return mockState;
      },
      setWifiShare: async (on) => {
        actionCalls.push(['setWifiShare', on]);
        mockState.config.wifiShareEnabled = on;
        return mockState;
      },
      toggleService: async (id, on) => {
        actionCalls.push(['toggleService', id, on]);
        const set = new Set(mockState.config.globalBlockedServices);
        if (on) set.add(id);
        else set.delete(id);
        mockState.config.globalBlockedServices = Array.from(set);
      },
      setSafeSearch: async (on) => {
        actionCalls.push(['setSafeSearch', on]);
        mockState.config.safeSearchEnabled = on;
      },
      setDeviceBypass: async (ip, bypass) => {
        actionCalls.push(['setDeviceBypass', ip, bypass]);
        const d = mockState.dashboard.devices.find((x) => x.ip === ip);
        if (d) d.bypassed = bypass;
      },
      updateDeviceRule: async (ip, rule) => {
        actionCalls.push(['updateDeviceRule', ip, rule]);
        mockState.config.deviceRules[ip] = rule;
        const d = mockState.dashboard.devices.find((x) => x.ip === ip);
        if (d) d.rule = rule;
      },
      addBlacklist: async (dom) => { actionCalls.push(['addBlacklist', dom]); return dom; },
      removeBlacklist: async (dom) => { actionCalls.push(['removeBlacklist', dom]); },
      addWhitelist: async (dom) => { actionCalls.push(['addWhitelist', dom]); return dom; },
      removeWhitelist: async (dom) => { actionCalls.push(['removeWhitelist', dom]); },
      testDomain: async (dom) => ({ blocked: dom.includes('ads'), reason: 'blocklist', matchedRule: dom }),
      getLogs: async () => [{ timestamp: Date.now(), isLocal: false, clientIp: '192.168.1.42', domain: 'ads.tiktok.com', status: 'blocked', reason: 'blocklist' }],
      updateBlocklists: async () => [{ id: 'adguard', ok: true }],
      flushCache: async () => { actionCalls.push(['flushCache']); },
    };

    bot = new TelegramController({
      store,
      actions,
      apiBase: `http://127.0.0.1:${mockPort}`,
    });
  });

  after(async () => {
    bot.stop();
    await new Promise((r) => mockApi.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('verifies Bot Token via getMe cleanly', async () => {
    const info = await bot.testConnection();
    assert.equal(info.username, 'NetShieldTestBot');
  });

  it('blocks unauthorized Chat IDs and pairs cleanly via 6-digit /pair code', async () => {
    actionCalls = [];
    sentRequests = [];

    // Unauthorized attempt to turn off DNS
    await bot.handleUpdate({
      message: { chat: { id: 777001 }, from: { first_name: 'Stranger' }, text: '/off' },
    });
    assert.equal(actionCalls.length, 0);
    assert.ok(sentRequests.some((r) => r.method === 'sendMessage' && r.body.text.includes('chưa được cấp quyền')));

    // Generate pairing code & pair legitimately
    const pair = bot.generatePairingCode();
    assert.match(pair.code, /^\d{6}$/);

    sentRequests = [];
    await bot.handleUpdate({
      message: { chat: { id: 888999 }, from: { first_name: 'Huy', username: 'huythuan' }, text: `/pair ${pair.code}` },
    });
    assert.equal(bot.isAuthorized('888999'), true);
    assert.ok(sentRequests.some((r) => r.method === 'sendMessage' && r.body.text.includes('Ghép nối thành công')));
  });

  it('executes authorized slash commands (on/off, pause, wifi, services, block/allow)', async () => {
    actionCalls = [];
    const send = (text) =>
      bot.handleUpdate({
        message: { chat: { id: 888999 }, from: { first_name: 'Huy' }, text },
      });

    await send('/off');
    await send('/on');
    await send('/pause 10');
    await send('/resume');
    await send('/wifi off');
    await send('/service tiktok on');
    await send('/service safesearch on');
    await send('/block tracker.vn');
    await send('/allow bank.vn');
    await send('/flush');

    assert.deepEqual(actionCalls, [
      ['setProtection', false],
      ['setProtection', true],
      ['pauseFor', 10],
      ['resumePause'],
      ['setWifiShare', false],
      ['toggleService', 'tiktok', true],
      ['setSafeSearch', true],
      ['addBlacklist', 'tracker.vn'],
      ['addWhitelist', 'bank.vn'],
      ['flushCache'],
    ]);
  });

  it('handles inline keyboard button callbacks for DNS, services, and per-device lock/bypass', async () => {
    actionCalls = [];
    sentRequests = [];

    const click = (data) =>
      bot.handleUpdate({
        callback_query: {
          id: 'cb-1',
          from: { first_name: 'Huy' },
          message: { message_id: 42, chat: { id: 888999 } },
          data,
        },
      });

    await click('act:pause:15');
    await click('svc:smarttv:1');
    await click('devact:bypass:192.168.1.42:1');
    await click('devact:lock:192.168.1.42:1');

    assert.equal(actionCalls[0][0], 'pauseFor');
    assert.equal(actionCalls[0][1], 15);
    assert.deepEqual(actionCalls[1], ['toggleService', 'smarttv', true]);
    assert.deepEqual(actionCalls[2], ['setDeviceBypass', '192.168.1.42', true]);
    assert.equal(actionCalls[3][0], 'updateDeviceRule');
    assert.equal(actionCalls[3][2].schedule.mode, 'block_all');
    assert.ok(sentRequests.some((r) => r.method === 'editMessageText'));
  });

  it('pushes phishing, IP change, and new device notifications to authorized chats', async () => {
    sentRequests = [];
    await bot.notifyPhishingAlert({ deviceName: 'iPhone 15 Pro', clientIp: '192.168.1.42', domain: 'scam.vn' });
    await bot.notifyIpChanged({ oldIp: '192.168.1.5', newIp: '192.168.1.12' });
    await bot.notifyNewDevice({ name: 'Samsung TV', ip: '192.168.1.90', vendor: 'Samsung' });

    const msgs = sentRequests.filter((r) => r.method === 'sendMessage').map((r) => r.body.text);
    assert.equal(msgs.length, 3);
    assert.ok(msgs[0].includes('scam.vn'));
    assert.ok(msgs[1].includes('192.168.1.12'));
    assert.ok(msgs[2].includes('Samsung TV'));
  });
});
