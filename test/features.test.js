'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const dgram = require('dgram');
const fs = require('fs');
const os = require('os');
const path = require('path');
const dnsPacket = require('dns-packet');

const { ConfigStore } = require('../src/config/store');
const { FilterEngine } = require('../src/dns/filterEngine');
const { DnsServer } = require('../src/dns/dnsServer');
const {
  matchBlockedService,
  getSafeSearchIp,
  isScheduleActiveNow,
} = require('../src/dns/serviceCatalog');
const {
  lookupVendorFromMac,
  parseArpOutput,
} = require('../src/system/vendorLookup');

function sendUdpQuery(port, name, type = 'A', id = 0x2222) {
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
      reject(new Error('UDP test timeout'));
    }, 3000);
    sock.once('message', (msg) => {
      clearTimeout(timer);
      sock.close();
      resolve(dnsPacket.decode(msg));
    });
    sock.send(buf, port, '127.0.0.1');
  });
}

describe('Service Catalog, SafeSearch & Schedules', () => {
  it('matches subdomains for TikTok, Smart TV, Adult, Gaming, and Phishing services', () => {
    assert.equal(matchBlockedService('v16.tiktokcdn.com', ['tiktok']).serviceId, 'tiktok');
    assert.equal(matchBlockedService('ads.samsung.com', ['smarttv']).serviceId, 'smarttv');
    assert.equal(matchBlockedService('vcb-digibank-vn.com', ['phishing']).serviceId, 'phishing');
    assert.equal(matchBlockedService('www.roblox.com', ['gaming']).serviceId, 'gaming');
    assert.equal(matchBlockedService('example.com', ['tiktok', 'smarttv', 'gaming']), null);
  });

  it('returns official SafeSearch VIPs for Google, Bing, YouTube, and DuckDuckGo', () => {
    assert.equal(getSafeSearchIp('www.google.com'), '216.239.38.120');
    assert.equal(getSafeSearchIp('www.google.com.vn'), '216.239.38.120');
    assert.equal(getSafeSearchIp('www.bing.com'), '204.79.197.220');
    assert.equal(getSafeSearchIp('www.youtube.com'), '216.239.38.120');
    assert.equal(getSafeSearchIp('duckduckgo.com'), '52.142.124.215');
    assert.equal(getSafeSearchIp('github.com'), null);
  });

  it('evaluates same-day and overnight schedules accurately across day boundaries', () => {
    const daytime = { enabled: true, start: '08:00', end: '17:00', days: [1, 2, 3, 4, 5] };
    // Monday 10:30 -> active
    assert.equal(isScheduleActiveNow(daytime, new Date(2026, 11, 21, 10, 30)), true);
    // Monday 18:00 -> inactive
    assert.equal(isScheduleActiveNow(daytime, new Date(2026, 11, 21, 18, 0)), false);
    // Sunday 10:30 -> inactive
    assert.equal(isScheduleActiveNow(daytime, new Date(2026, 11, 20, 10, 30)), false);

    // Overnight bedtime: Friday only (day 5), 22:00 -> 06:00
    const overnight = { enabled: true, start: '22:00', end: '06:00', days: [5] };
    // Friday Dec 25, 2026 23:15 -> active
    assert.equal(isScheduleActiveNow(overnight, new Date(2026, 11, 25, 23, 15)), true);
    // Saturday Dec 26, 2026 02:30 (continuation of Friday night) -> active
    assert.equal(isScheduleActiveNow(overnight, new Date(2026, 11, 26, 2, 30)), true);
    // Saturday Dec 26, 2026 06:15 -> inactive
    assert.equal(isScheduleActiveNow(overnight, new Date(2026, 11, 26, 6, 15)), false);
    // Saturday Dec 26, 2026 23:00 -> inactive (Saturday not in [5])
    assert.equal(isScheduleActiveNow(overnight, new Date(2026, 11, 26, 23, 0)), false);
  });
});

describe('Vendor Lookup (ARP + MAC OUI)', () => {
  it('identifies consumer brands and detects randomized Private Wi-Fi MACs', () => {
    assert.equal(lookupVendorFromMac('00-25-00-aa-bb-cc').vendor, 'Apple');
    assert.equal(lookupVendorFromMac('00:12:47:11:22:33').vendor, 'Samsung');
    assert.equal(lookupVendorFromMac('64-09-80-11-22-33').vendor, 'Xiaomi');
    assert.equal(lookupVendorFromMac('00-1c-62-aa-bb-cc').vendor, 'LG');
    assert.equal(lookupVendorFromMac('10-7c-61-4f-22-86').vendor, 'ASUS');

    const priv = lookupVendorFromMac('02-11-22-33-44-55');
    assert.equal(priv.isRandomized, true);
    assert.ok(priv.vendor.includes('MAC riêng tư'));
  });

  it('parses Windows arp -a output while skipping broadcast and multicast entries', () => {
    const sample = `
Interface: 192.168.1.5 --- 0xd
  Internet Address      Physical Address      Type
  192.168.1.1           14-cc-20-aa-bb-cc     dynamic
  192.168.1.42          00-25-00-11-22-33     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
    `;
    const map = parseArpOutput(sample);
    assert.equal(map.size, 2);
    assert.equal(map.get('192.168.1.1').vendor, 'TP-Link');
    assert.equal(map.get('192.168.1.42').vendor, 'Apple');
    assert.equal(map.has('192.168.1.255'), false);
  });
});

describe('ConfigStore Export / Import Backup', () => {
  it('exports settings cleanly without leaking githubToken and imports back intact', () => {
    const dir1 = fs.mkdtempSync(path.join(os.tmpdir(), 'ns-bak-src-'));
    const dir2 = fs.mkdtempSync(path.join(os.tmpdir(), 'ns-bak-dst-'));
    try {
      const src = new ConfigStore(dir1);
      src.update({
        theme: 'light',
        githubToken: 'ghp_secret_must_not_export',
        globalBlockedServices: ['phishing', 'smarttv', 'tiktok'],
        safeSearchEnabled: true,
        customBlacklist: ['spam.vn'],
        customWhitelist: ['ok.vn'],
        deviceAliases: { '192.168.1.42': 'iPad Bé' },
        deviceRules: {
          '192.168.1.42': {
            blockedServices: ['tiktok', 'adult'],
            safeSearch: true,
            schedule: { enabled: true, start: '21:30', end: '06:30', days: [0, 1, 2, 3, 4, 5, 6], mode: 'block_all' },
          },
        },
      });

      const backup = src.exportBackup();
      assert.equal(backup.settings.githubToken, undefined);

      const dst = new ConfigStore(dir2);
      dst.importBackup(backup);
      assert.equal(dst.get('theme'), 'light');
      assert.equal(dst.get('safeSearchEnabled'), true);
      assert.deepEqual(dst.get('globalBlockedServices'), ['phishing', 'smarttv', 'tiktok']);
      assert.deepEqual(dst.get('customBlacklist'), ['spam.vn']);
      assert.equal(dst.get('deviceAliases')['192.168.1.42'], 'iPad Bé');
      assert.equal(dst.get('deviceRules')['192.168.1.42'].schedule.mode, 'block_all');

      assert.throws(() => dst.importBackup({ invalid: true }));
    } finally {
      fs.rmSync(dir1, { recursive: true, force: true });
      fs.rmSync(dir2, { recursive: true, force: true });
    }
  });
});

describe('Live DnsServer: Services, SafeSearch, Phishing Alerts, Timed Pause & Bedtime', () => {
  let tmpDir;
  let mockUpstream;
  let mockPort;
  let store;
  let filterEngine;
  let dnsServer;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ns-live-feat-'));
    mockUpstream = dgram.createSocket('udp4');
    mockUpstream.on('message', (msg, rinfo) => {
      const req = dnsPacket.decode(msg);
      const q = req.questions[0];
      const resp = dnsPacket.encode({
        id: req.id,
        type: 'response',
        flags: dnsPacket.RECURSION_AVAILABLE | dnsPacket.RECURSION_DESIRED,
        questions: [q],
        answers: q.type === 'A' ? [{ type: 'A', class: 'IN', name: q.name, ttl: 60, data: '1.2.3.4' }] : [],
      });
      mockUpstream.send(resp, rinfo.port, rinfo.address);
    });
    await new Promise((r) => mockUpstream.bind(0, '127.0.0.1', r));
    mockPort = mockUpstream.address().port;

    store = new ConfigStore(tmpDir);
    store.update({
      protectionEnabled: true,
      upstreamPreset: 'custom',
      upstreamMode: 'udp',
      customUpstreamPrimary: `127.0.0.1:${mockPort}`,
      customUpstreamSecondary: `127.0.0.1:${mockPort}`,
      globalBlockedServices: ['phishing', 'tiktok'],
      safeSearchEnabled: true,
    });
    filterEngine = new FilterEngine(store);
    filterEngine.loadAll();

    dnsServer = new DnsServer({ store, filterEngine, getLocalLanIps: () => ['192.168.1.5'] });
    await dnsServer.start({ host: '127.0.0.1', port: 0 });
  });

  after(async () => {
    await dnsServer.stop();
    await new Promise((r) => mockUpstream.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('blocks selected service domains and respects Whitelist overrides', async () => {
    const blocked = await sendUdpQuery(dnsServer.port, 'm.tiktok.com', 'A', 5001);
    assert.equal(blocked.answers[0].data, '0.0.0.0');

    filterEngine.addWhitelist('safe.tiktok.com');
    const allowed = await sendUdpQuery(dnsServer.port, 'safe.tiktok.com', 'A', 5002);
    assert.equal(allowed.answers[0].data, '1.2.3.4');
  });

  it('enforces SafeSearch IPv4 VIP and strips AAAA to prevent IPv6 bypass', async () => {
    const g4 = await sendUdpQuery(dnsServer.port, 'www.google.com', 'A', 5003);
    assert.equal(g4.answers[0].data, '216.239.38.120');

    const g6 = await sendUdpQuery(dnsServer.port, 'www.google.com', 'AAAA', 5004);
    assert.equal(g6.answers.length, 0);
  });

  it('blocks phishing domains and emits a real-time phishing-alert event', async () => {
    const alerts = [];
    dnsServer.on('phishing-alert', (a) => alerts.push(a));

    const resp = await sendUdpQuery(dnsServer.port, 'phishing-test.netshield.local', 'A', 5005);
    assert.equal(resp.answers[0].data, '0.0.0.0');
    assert.equal(alerts.length, 1);
    assert.equal(alerts[0].domain, 'phishing-test.netshield.local');
  });

  it('passes traffic through during timed pause and blocks immediately after resume', async () => {
    dnsServer.setPausedUntil(Date.now() + 60000);
    const duringPause = await sendUdpQuery(dnsServer.port, 'doubleclick.net', 'A', 5006);
    assert.equal(duringPause.answers[0].data, '1.2.3.4');

    dnsServer.setPausedUntil(null);
    dnsServer.cache.clear();
    const afterResume = await sendUdpQuery(dnsServer.port, 'doubleclick.net', 'A', 5007);
    assert.equal(afterResume.answers[0].data, '0.0.0.0');
  });

  it('enforces per-device bedtime block_all schedule even on clean domains', async () => {
    const now = new Date();
    const startH = String((now.getHours() + 23) % 24).padStart(2, '0');
    const endH = String((now.getHours() + 1) % 24).padStart(2, '0');
    store.update({
      deviceRules: {
        '127.0.0.1': {
          blockedServices: [],
          safeSearch: false,
          schedule: {
            enabled: true,
            start: `${startH}:00`,
            end: `${endH}:59`,
            days: [0, 1, 2, 3, 4, 5, 6],
            mode: 'block_all',
          },
        },
      },
    });
    dnsServer.cache.clear();

    const resp = await sendUdpQuery(dnsServer.port, 'clean-site.example.org', 'A', 5008);
    assert.equal(resp.answers[0].data, '0.0.0.0');
    const latest = dnsServer.getQueryLog({ limit: 1 })[0];
    assert.equal(latest.reason, 'schedule-bedtime');

    store.update({ deviceRules: {} });
  });

  it('removes a remote device cleanly while protecting local PC entry', () => {
    dnsServer.devices.set('192.168.1.77', {
      ip: '192.168.1.77',
      isLocal: false,
      totalQueries: 10,
      blockedQueries: 2,
      allowedQueries: 8,
      lastSeen: Date.now(),
    });
    assert.equal(dnsServer.devices.has('192.168.1.77'), true);
    assert.equal(dnsServer.removeDevice('192.168.1.77'), true);
    assert.equal(dnsServer.devices.has('192.168.1.77'), false);
    assert.throws(() => dnsServer.removeDevice('127.0.0.1'));
  });
});
