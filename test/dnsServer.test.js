'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const dgram = require('dgram');
const net = require('net');
const fs = require('fs');
const os = require('os');
const path = require('path');
const dnsPacket = require('dns-packet');

const { ConfigStore } = require('../src/config/store');
const { FilterEngine } = require('../src/dns/filterEngine');
const { DnsServer, isPrivateLanIp } = require('../src/dns/dnsServer');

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
      reject(new Error('UDP DNS test timeout'));
    }, 3000);

    sock.once('message', (msg) => {
      clearTimeout(timer);
      sock.close();
      resolve(dnsPacket.decode(msg));
    });
    sock.send(buf, port, host);
  });
}

function sendTcpDnsQuery(port, host, name, type = 'A', id = 0x4321) {
  return new Promise((resolve, reject) => {
    const client = net.createConnection({ port, host }, () => {
      const payload = dnsPacket.encode({
        id,
        type: 'query',
        flags: dnsPacket.RECURSION_DESIRED,
        questions: [{ type, class: 'IN', name }],
      });
      const len = Buffer.allocUnsafe(2);
      len.writeUInt16BE(payload.length, 0);
      client.write(Buffer.concat([len, payload]));
    });

    let acc = Buffer.alloc(0);
    const timer = setTimeout(() => {
      client.destroy();
      reject(new Error('TCP DNS test timeout'));
    }, 3000);

    client.on('data', (chunk) => {
      acc = Buffer.concat([acc, chunk]);
      if (acc.length >= 2) {
        const expected = acc.readUInt16BE(0);
        if (acc.length >= expected + 2) {
          clearTimeout(timer);
          const decoded = dnsPacket.decode(acc.subarray(2, 2 + expected));
          client.end();
          resolve(decoded);
        }
      }
    });
    client.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

describe('DnsServer (UDP + TCP + Blocking + Cache + ACL)', () => {
  let tmpDir;
  let store;
  let filterEngine;
  let mockUpstream;
  let mockUpstreamPort;
  let upstreamHits = 0;
  let dnsServer;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'netshield-dns-test-'));

    // Start local mock UDP upstream server (works 100% offline)
    mockUpstream = dgram.createSocket('udp4');
    mockUpstream.on('message', (msg, rinfo) => {
      upstreamHits++;
      const req = dnsPacket.decode(msg);
      const q = req.questions[0];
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
    await new Promise((resolve) => mockUpstream.bind(0, '127.0.0.1', resolve));
    mockUpstreamPort = mockUpstream.address().port;

    store = new ConfigStore(tmpDir);
    store.update({
      protectionEnabled: true,
      wifiShareEnabled: false,
      upstreamPreset: 'custom',
      upstreamMode: 'udp',
      customUpstreamPrimary: `127.0.0.1:${mockUpstreamPort}`,
      customUpstreamSecondary: `127.0.0.1:${mockUpstreamPort}`,
      blockResponseMode: 'null',
    });

    filterEngine = new FilterEngine(store);
    filterEngine.loadAll();

    dnsServer = new DnsServer({
      store,
      filterEngine,
      getLocalLanIps: () => ['192.168.1.99'],
    });
    await dnsServer.start({ host: '127.0.0.1', port: 0 });
  });

  after(async () => {
    await dnsServer.stop();
    await new Promise((r) => mockUpstream.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('blocks ad domains over UDP with 0.0.0.0 (A), :: (AAAA), and empty (HTTPS)', async () => {
    const resA = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', 'ads.doubleclick.net', 'A', 1001);
    assert.equal(resA.id, 1001);
    assert.equal(resA.answers.length, 1);
    assert.equal(resA.answers[0].data, '0.0.0.0');

    const resAAAA = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', 'adtest.netshield.local', 'AAAA', 1002);
    assert.equal(resAAAA.answers.length, 1);
    assert.equal(resAAAA.answers[0].data, '::');

    const resHttps = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', 'ads.tiktok.com', 'HTTPS', 1003);
    assert.equal(resHttps.answers.length, 0);
    assert.equal((resHttps.flags || 0) & 0x0f, 0); // NOERROR
  });

  it('supports NXDOMAIN block response mode', async () => {
    store.update({ blockResponseMode: 'nxdomain' });
    const res = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', 'doubleclick.net', 'A', 1004);
    assert.equal((res.flags || 0) & 0x0f, 3); // NXDOMAIN
    assert.equal(res.answers.length, 0);
    store.update({ blockResponseMode: 'null' });
  });

  it('forwards clean domains to upstream and serves subsequent queries from LRU cache', async () => {
    upstreamHits = 0;
    const res1 = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', 'clean.example.com', 'A', 2001);
    assert.equal(res1.id, 2001);
    assert.equal(res1.answers[0].data, '93.184.216.34');
    assert.equal(upstreamHits, 1);

    // Second query should hit cache with rewritten transaction ID
    const res2 = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', 'clean.example.com', 'A', 2002);
    assert.equal(res2.id, 2002);
    assert.equal(res2.answers[0].data, '93.184.216.34');
    assert.equal(upstreamHits, 1); // No extra upstream hit!
  });

  it('handles TCP DNS queries for both blocked and clean domains', async () => {
    const blockedTcp = await sendTcpDnsQuery(dnsServer.port, '127.0.0.1', 'admicro.vn', 'A', 3001);
    assert.equal(blockedTcp.id, 3001);
    assert.equal(blockedTcp.answers[0].data, '0.0.0.0');

    const cleanTcp = await sendTcpDnsQuery(dnsServer.port, '127.0.0.1', 'tcp-clean.example.com', 'A', 3002);
    assert.equal(cleanTcp.id, 3002);
    assert.equal(cleanTcp.answers[0].data, '93.184.216.34');
  });

  it('resolves status.netshield.local directly to the PC LAN IP for mobile verification', async () => {
    const probe = await sendUdpDnsQuery(dnsServer.port, '127.0.0.1', 'status.netshield.local', 'A', 4001);
    assert.equal(probe.answers.length, 1);
    assert.equal(probe.answers[0].data, '192.168.1.99');
  });

  it('validates private LAN ACL strictly to prevent open resolver abuse', () => {
    assert.equal(isPrivateLanIp('127.0.0.1'), true);
    assert.equal(isPrivateLanIp('192.168.1.45'), true);
    assert.equal(isPrivateLanIp('::ffff:192.168.0.12'), true);
    assert.equal(isPrivateLanIp('10.0.0.8'), true);
    assert.equal(isPrivateLanIp('172.16.5.2'), true);
    assert.equal(isPrivateLanIp('8.8.8.8'), false);
    assert.equal(isPrivateLanIp('203.0.113.10'), false);
    assert.equal(isPrivateLanIp('172.32.0.1'), false);
  });

  it('records query logs, top blocked domains, and per-device stats accurately', () => {
    const dash = dnsServer.getDashboardData();
    assert.ok(dash.sessionStats.totalQueries >= 6);
    assert.ok(dash.sessionStats.blockedQueries >= 4);
    assert.ok(dash.devices.length >= 1);
    assert.equal(dash.devices[0].isLocal, true);

    const blockedLogs = dnsServer.getQueryLog({ status: 'blocked' });
    assert.ok(blockedLogs.length >= 4);
    assert.ok(blockedLogs.every((l) => l.status === 'blocked'));
  });
});
