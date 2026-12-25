'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const dgram = require('dgram');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const dnsPacket = require('dns-packet');

const { ConfigStore } = require('../src/config/store');
const { FilterEngine } = require('../src/dns/filterEngine');
const { pruneRedundantSubdomains } = require('../src/dns/filterWorker');
const { DnsServer, DnsCache, UpstreamUdpPool, ESTIMATED_BYTES_PER_BLOCK } = require('../src/dns/dnsServer');
const { TelegramController } = require('../src/system/telegramBot');
const { getPublicServiceCatalog } = require('../src/dns/serviceCatalog');
const { probeUdpLatency } = require('../src/system/diagnostics');

function sendUdpDnsQuery(port, host, name, type = 'A', id = 0x1234) {
  return new Promise((resolve, reject) => {
    const sock = dgram.createSocket('udp4');
    const buf = dnsPacket.encode({
      id,
      type: 'query',
      flags: dnsPacket.RECURSION_DESIRED,
      questions: [{ type, class: 'IN', name }],
    });
    const timer = setTimeout(() => {
      sock.close();
      reject(new Error(`UDP DNS test timeout for ${name}`));
    }, 3000);

    sock.once('message', (msg) => {
      clearTimeout(timer);
      sock.close();
      resolve(dnsPacket.decode(msg));
    });
    sock.send(buf, port, host);
  });
}

describe('v2.1.0 Core Performance (Pruning, Cached Summary, Worker Thread, UDP Pool, Optimistic & Negative Cache)', () => {
  let tmpDir;
  let store;

  before(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'netshield-v210-perf-'));
    store = new ConfigStore(tmpDir);
  });

  after(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('prunes redundant subdomains while preserving intermediate exceptions', () => {
    const set = new Set([
      'doubleclick.net',
      'ad.doubleclick.net',
      'stats.g.doubleclick.net',
      'safe.sub.doubleclick.net',
      'tracker.example.org',
      'example.org',
    ]);
    const exceptions = new Set(['sub.doubleclick.net']);
    const pruned = pruneRedundantSubdomains(set, exceptions);

    assert.equal(pruned, 3); // ad.doubleclick.net, stats.g.doubleclick.net, tracker.example.org
    assert.equal(set.has('doubleclick.net'), true);
    assert.equal(set.has('ad.doubleclick.net'), false);
    assert.equal(set.has('stats.g.doubleclick.net'), false);
    assert.equal(set.has('safe.sub.doubleclick.net'), true); // protected by exception on sub.doubleclick.net
    assert.equal(set.has('example.org'), true);
    assert.equal(set.has('tracker.example.org'), false);
  });

  it('caches FilterEngine.getSummary() and loads large lists cleanly via Worker Thread loadAllAsync()', async () => {
    const srcId = 'adguard-dns';
    const cachePath = store.getListCachePath(srcId);
    fs.writeFileSync(
      cachePath,
      [
        '||ads-root.test^',
        '||a.ads-root.test^',
        '||b.a.ads-root.test^',
        '||standalone-tracker.test^',
        '@@||allowed.ads-root.test^',
      ].join('\n'),
      'utf8'
    );

    const engine = new FilterEngine(store);
    const summaryAsync = await engine.loadAllAsync();
    assert.ok(summaryAsync.prunedSubdomainsCount >= 2);
    assert.equal(engine.check('x.ads-root.test').blocked, true);
    assert.equal(engine.check('allowed.ads-root.test').blocked, false);
    assert.equal(engine.check('standalone-tracker.test').blocked, true);

    // Cached summary avoids recomputing massive Sets on repeated ticks
    const cachedRef1 = engine._cachedSummary;
    const s1 = engine.getSummary();
    const s2 = engine.getSummary();
    assert.deepEqual(s1, s2);
    assert.strictEqual(engine._cachedSummary, cachedRef1);

    // Mutating custom rules invalidates & updates cached summary properly
    engine.addBlacklist('new-custom-ad.test');
    const s3 = engine.getSummary();
    assert.notStrictEqual(engine._cachedSummary, cachedRef1);
    assert.equal(s3.customBlacklistCount, 1);
  });

  it('multiplexes concurrent queries cleanly over a single persistent UpstreamUdpPool socket', async () => {
    const mock = dgram.createSocket('udp4');
    const clientPortsSeen = new Set();
    mock.on('message', (msg, rinfo) => {
      clientPortsSeen.add(rinfo.port);
      const req = dnsPacket.decode(msg);
      const q = req.questions[0];
      const ipLast = q.name.startsWith('one') ? '10' : q.name.startsWith('two') ? '20' : '30';
      const resp = dnsPacket.encode({
        id: req.id,
        type: 'response',
        flags: dnsPacket.RECURSION_AVAILABLE | dnsPacket.RECURSION_DESIRED,
        questions: [q],
        answers: [{ type: 'A', class: 'IN', name: q.name, ttl: 60, data: `198.51.100.${ipLast}` }],
      });
      setTimeout(() => mock.send(resp, rinfo.port, rinfo.address), ipLast === '10' ? 25 : 5);
    });
    await new Promise((r) => mock.bind(0, '127.0.0.1', r));
    const port = mock.address().port;

    const pool = new UpstreamUdpPool();
    try {
      const makeQ = (name, id) =>
        dnsPacket.encode({
          id,
          type: 'query',
          flags: dnsPacket.RECURSION_DESIRED,
          questions: [{ type: 'A', class: 'IN', name }],
        });

      const [r1, r2, r3] = await Promise.all([
        pool.query(makeQ('one.test', 0x1111), '127.0.0.1', port, 2000),
        pool.query(makeQ('two.test', 0x2222), '127.0.0.1', port, 2000),
        pool.query(makeQ('three.test', 0x3333), '127.0.0.1', port, 2000),
      ]);

      const d1 = dnsPacket.decode(r1);
      const d2 = dnsPacket.decode(r2);
      const d3 = dnsPacket.decode(r3);
      assert.equal(d1.id, 0x1111);
      assert.equal(d1.answers[0].data, '198.51.100.10');
      assert.equal(d2.id, 0x2222);
      assert.equal(d2.answers[0].data, '198.51.100.20');
      assert.equal(d3.id, 0x3333);
      assert.equal(d3.answers[0].data, '198.51.100.30');

      // All 3 concurrent queries reused ONE persistent UDP socket!
      assert.equal(clientPortsSeen.size, 1);

      // Verify probeUdpLatency utility works on local mock too
      const probe = await probeUdpLatency('127.0.0.1', port, 1500);
      assert.equal(probe.ok, true);
      assert.ok(probe.latencyMs >= 1);
    } finally {
      pool.closeAll();
      await new Promise((r) => mock.close(r));
    }
  });

  it('supports Optimistic stale serving and Negative NXDOMAIN caching in DnsCache', () => {
    const cache = new DnsCache(100);
    const buf = Buffer.from([0xaa, 0xbb, 0x01, 0x02]);
    cache.set('stale.test:A', buf, 1, { isNegative: false });

    // Force fresh expiry into stale grace window
    const item = cache.map.get('stale.test:A');
    item.freshUntil = Date.now() - 5000;
    item.staleUntil = Date.now() + 60000;

    // With allowStale=false -> miss
    assert.equal(cache.get('stale.test:A', { allowStale: false }), null);

    // Re-insert & test allowStale=true -> optimistic stale hit!
    cache.set('stale.test:A', buf, 1, { isNegative: false });
    const item2 = cache.map.get('stale.test:A');
    item2.freshUntil = Date.now() - 5000;
    item2.staleUntil = Date.now() + 60000;
    const hit = cache.get('stale.test:A', { allowStale: true });
    assert.ok(hit);
    assert.equal(hit.stale, true);
    assert.equal(cache.getStats().staleHits, 1);

    // Negative cache never serves stale
    cache.set('nx.test:A', buf, 45, { isNegative: true });
    const negHit = cache.get('nx.test:A', { allowStale: true });
    assert.ok(negHit);
    assert.equal(negHit.isNegative, true);
    assert.equal(negHit.stale, false);
    assert.equal(cache.getStats().negativeHits, 1);
  });
});

describe('v2.1.0 Deep Blocking & Utilities (CNAME Cloaking, Canary Guard, Focus Mode, Rewrites, Daily History)', () => {
  let tmpDir;
  let store;
  let filterEngine;
  let mockUpstream;
  let mockUpstreamPort;
  let upstreamCount = 0;
  let dnsServer;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'netshield-v210-dns-'));

    mockUpstream = dgram.createSocket('udp4');
    mockUpstream.on('message', (msg, rinfo) => {
      upstreamCount++;
      const req = dnsPacket.decode(msg);
      const q = req.questions[0];
      const name = String(q.name).toLowerCase();

      if (name === 'metrics.brand.example') {
        // CNAME cloaking pointing to a known ad tracker (criteo / doubleclick)
        const resp = dnsPacket.encode({
          id: req.id,
          type: 'response',
          flags: dnsPacket.RECURSION_AVAILABLE | dnsPacket.RECURSION_DESIRED,
          questions: [q],
          answers: [
            { type: 'CNAME', class: 'IN', name: q.name, ttl: 120, data: 'trk.doubleclick.net' },
            { type: 'A', class: 'IN', name: 'trk.doubleclick.net', ttl: 120, data: '203.0.113.55' },
          ],
        });
        mockUpstream.send(resp, rinfo.port, rinfo.address);
        return;
      }

      if (name === 'does-not-exist.example') {
        // NXDOMAIN response
        const resp = dnsPacket.encode({
          id: req.id,
          type: 'response',
          flags: dnsPacket.RECURSION_AVAILABLE | dnsPacket.RECURSION_DESIRED | 3, // rcode 3 = NXDOMAIN
          questions: [q],
          answers: [],
        });
        mockUpstream.send(resp, rinfo.port, rinfo.address);
        return;
      }

      const resp = dnsPacket.encode({
        id: req.id,
        type: 'response',
        flags: dnsPacket.RECURSION_AVAILABLE | dnsPacket.RECURSION_DESIRED,
        questions: [q],
        answers:
          q.type === 'A'
            ? [{ type: 'A', class: 'IN', name: q.name, ttl: 120, data: '93.184.216.34' }]
            : [],
      });
      mockUpstream.send(resp, rinfo.port, rinfo.address);
    });
    await new Promise((r) => mockUpstream.bind(0, '127.0.0.1', r));
    mockUpstreamPort = mockUpstream.address().port;

    store = new ConfigStore(tmpDir);
    store.update({
      protectionEnabled: true,
      wifiShareEnabled: false,
      cnameCloakingEnabled: true,
      blockCanaryDomains: true,
      optimisticCacheEnabled: true,
      upstreamPreset: 'custom',
      upstreamMode: 'udp',
      customUpstreamPrimary: `127.0.0.1:${mockUpstreamPort}`,
      customUpstreamSecondary: `127.0.0.1:${mockUpstreamPort}`,
      blockResponseMode: 'null',
      dnsRewrites: [
        { id: 'rw-1', domain: 'router.home', ip: '192.168.1.1', enabled: true },
        { id: 'rw-2', domain: 'disabled.home', ip: '192.168.1.9', enabled: false },
      ],
    });

    filterEngine = new FilterEngine(store);
    filterEngine.loadAll();

    dnsServer = new DnsServer({
      store,
      filterEngine,
      getLocalLanIps: () => ['192.168.1.5'],
    });
    await dnsServer.start({ host: '127.0.0.1', port: 0 });
  });

  after(async () => {
    await dnsServer.stop();
    await new Promise((r) => mockUpstream.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('detects and blocks CNAME Cloaking trackers while respecting custom Whitelist', async () => {
    const res = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', 'metrics.brand.example', 'A', 5001);
    assert.equal(res.answers.length, 1);
    assert.equal(res.answers[0].data, '0.0.0.0');

    const logs = dnsServer.getQueryLog({ search: 'metrics.brand.example', limit: 5 });
    assert.equal(logs[0].status, 'blocked');
    assert.equal(logs[0].reason, 'cname-cloak');
    assert.ok(logs[0].matchedRule.includes('doubleclick.net'));

    // Whitelisting origin allows CNAME to pass cleanly
    filterEngine.addWhitelist('metrics.brand.example');
    dnsServer.cache.clear();
    const allowedRes = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', 'metrics.brand.example', 'A', 5002);
    assert.ok(allowedRes.answers.some((a) => a.type === 'A' && a.data === '203.0.113.55'));
    filterEngine.removeWhitelist('metrics.brand.example');
  });

  it('returns RFC-compliant NXDOMAIN for Canary Domains (Firefox DoH & Apple iCloud Private Relay)', async () => {
    for (const canary of ['use-application-dns.net', 'mask.icloud.com', 'mask-h2.icloud.com']) {
      const res = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', canary, 'A', 5100);
      assert.equal((res.flags || 0) & 0x0f, 3, `Expected NXDOMAIN for ${canary}`);
      assert.equal(res.answers.length, 0);
    }
    const logs = dnsServer.getQueryLog({ search: 'use-application-dns.net', limit: 2 });
    assert.equal(logs[0].reason, 'canary-guard');
  });

  it('activates and deactivates Focus Mode (Pomodoro) cleanly', async () => {
    // Before focus mode: tiktok.com & youtube.com allowed
    const beforeRes = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', 'tiktok.com', 'A', 5201);
    assert.equal(beforeRes.answers[0].data, '93.184.216.34');

    // Enable Focus Mode for 60s
    dnsServer.setFocusUntil(Date.now() + 60000);
    dnsServer.cache.clear();
    assert.equal(dnsServer.isFocusActive(), true);

    const focusedTikTok = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', 'www.tiktok.com', 'A', 5202);
    assert.equal(focusedTikTok.answers[0].data, '0.0.0.0');
    const focusedYt = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', 'www.youtube.com', 'A', 5203);
    assert.equal(focusedYt.answers[0].data, '0.0.0.0');

    const focusLogs = dnsServer.getQueryLog({ search: 'www.tiktok.com', limit: 2 });
    assert.equal(focusLogs[0].reason, 'focus-mode');

    // Turn off Focus Mode -> unblocked immediately
    dnsServer.setFocusUntil(null);
    dnsServer.cache.clear();
    assert.equal(dnsServer.isFocusActive(), false);
    const afterRes = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', 'www.tiktok.com', 'A', 5204);
    assert.equal(afterRes.answers[0].data, '93.184.216.34');
  });

  it('resolves enabled Local Custom DNS Rewrites and skips disabled entries', async () => {
    const rwA = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', 'router.home', 'A', 5301);
    assert.equal(rwA.answers.length, 1);
    assert.equal(rwA.answers[0].data, '192.168.1.1');

    // IPv4 rewrite returns empty NOERROR for AAAA
    const rwAAAA = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', 'router.home', 'AAAA', 5302);
    assert.equal(rwAAAA.answers.length, 0);
    assert.equal((rwAAAA.flags || 0) & 0x0f, 0);

    const rwLogs = dnsServer.getQueryLog({ search: 'router.home', limit: 2 });
    assert.equal(rwLogs[0].status, 'rewrite');
    assert.equal(rwLogs[0].matchedRule, '192.168.1.1');

    // Disabled rewrite falls through to upstream
    const disRes = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', 'disabled.home', 'A', 5303);
    assert.equal(disRes.answers[0].data, '93.184.216.34');
  });

  it('caches NXDOMAIN negative responses and records 7/30-day history & bandwidth saved', async () => {
    upstreamCount = 0;
    const nx1 = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', 'does-not-exist.example', 'A', 5401);
    assert.equal((nx1.flags || 0) & 0x0f, 3);
    assert.equal(upstreamCount, 1);

    // Second NXDOMAIN query hits negative cache
    const nx2 = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', 'does-not-exist.example', 'A', 5402);
    assert.equal((nx2.flags || 0) & 0x0f, 3);
    assert.equal(upstreamCount, 1);

    const dash = dnsServer.getDashboardData();
    assert.equal(dash.daily7.length, 7);
    assert.equal(dash.daily30.length, 30);
    const today = dash.daily7[dash.daily7.length - 1];
    assert.ok(today.total > 0);
    assert.ok(today.blocked > 0);
    assert.equal(dash.lifetimeStats.estimatedSavedBytes, dash.lifetimeStats.blockedQueries * ESTIMATED_BYTES_PER_BLOCK);
  });
});

describe('v2.1.0 Telegram Upgrades (/focus, /report, Inline Focus & Daily Digest)', () => {
  let mockApi;
  let mockPort;
  let sentRequests = [];
  let tmpDir;
  let store;
  let bot;
  let focusCalls = [];
  let mockState;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'netshield-v210-tg-'));
    mockApi = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        const parsed = body ? JSON.parse(body) : null;
        const method = req.url.split('/').pop();
        sentRequests.push({ method, body: parsed });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, result: { message_id: 99 } }));
      });
    });
    await new Promise((r) => mockApi.listen(0, '127.0.0.1', r));
    mockPort = mockApi.address().port;

    store = new ConfigStore(tmpDir);
    store.update({
      telegram: {
        enabled: true,
        botToken: '12345:TEST_TOKEN',
        allowedUsers: [{ chatId: '100200', name: 'Huy', username: 'huythuan', addedAt: new Date().toISOString() }],
        dailyDigestEnabled: true,
        dailyDigestTime: '21:00',
      },
    });

    mockState = {
      config: { protectionEnabled: true, wifiShareEnabled: true, globalBlockedServices: ['phishing'] },
      serviceCatalog: getPublicServiceCatalog(),
      pausedUntil: null,
      focusUntil: null,
      network: { primaryIp: '192.168.1.5' },
      dashboard: {
        status: { running: true, cache: { size: 42, hits: 40, misses: 10, staleHits: 5 } },
        sessionStats: { totalQueries: 200, blockedQueries: 50 },
        lifetimeStats: { totalQueries: 1000, blockedQueries: 250, estimatedSavedBytes: 250 * 18432 },
        filterSummary: { totalBlockedRules: 200000, prunedSubdomainsCount: 45000 },
        topBlocked: [{ domain: 'ads.doubleclick.net', count: 18 }],
        devices: [{ ip: '127.0.0.1', name: 'Máy tính này (PC)', isLocal: true, totalQueries: 200, blockedQueries: 50 }],
        daily7: [
          { date: '2026-12-19', label: '19/12', total: 100, blocked: 25, allowed: 75, savedBytes: 25 * 18432 },
          { date: '2026-12-20', label: '20/12', total: 200, blocked: 60, allowed: 140, savedBytes: 60 * 18432 },
        ],
      },
    };

    bot = new TelegramController({
      store,
      apiBase: `http://127.0.0.1:${mockPort}`,
      actions: {
        getSnapshot: async () => mockState,
        startFocus: async (mins) => {
          focusCalls.push(['start', mins]);
          mockState.focusUntil = Date.now() + mins * 60000;
          return mockState;
        },
        stopFocus: async () => {
          focusCalls.push(['stop']);
          mockState.focusUntil = null;
          return mockState;
        },
      },
    });
  });

  after(async () => {
    bot.stop();
    await new Promise((r) => mockApi.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('handles /focus 60, /focus off, inline focus buttons, /report, and sendDailyDigest()', async () => {
    sentRequests = [];
    focusCalls = [];

    await bot.handleUpdate({ message: { chat: { id: 100200 }, from: { first_name: 'Huy' }, text: '/focus 60' } });
    await bot.handleUpdate({ message: { chat: { id: 100200 }, from: { first_name: 'Huy' }, text: '/focus off' } });
    await bot.handleUpdate({
      callback_query: { id: 'cb1', from: { first_name: 'Huy' }, message: { chat: { id: 100200 }, message_id: 99 }, data: 'act:focus:30' },
    });
    assert.deepEqual(focusCalls, [['start', 60], ['stop'], ['start', 30]]);

    sentRequests = [];
    await bot.handleUpdate({ message: { chat: { id: 100200 }, from: { first_name: 'Huy' }, text: '/report' } });
    assert.ok(sentRequests.some((r) => r.method === 'sendMessage' && r.body.text.includes('Báo cáo NetShield')));

    sentRequests = [];
    const digestRes = await bot.sendDailyDigest(mockState);
    assert.equal(digestRes.sent, 1);
    assert.ok(sentRequests.some((r) => r.method === 'sendMessage' && r.body.text.includes('Báo cáo tổng kết cuối ngày')));
  });
});
