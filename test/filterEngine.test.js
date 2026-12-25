'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { ConfigStore } = require('../src/config/store');
const { FilterEngine, normalizeDomain, parseBlocklistContent } = require('../src/dns/filterEngine');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'netshield-filter-test-'));
}

describe('FilterEngine & Parsers', () => {
  it('normalizes domains and URLs cleanly', () => {
    assert.equal(normalizeDomain('  HTTPS://ADS.Example.COM/banner?id=1  '), 'ads.example.com');
    assert.equal(normalizeDomain('*.tracker.net.'), 'tracker.net');
    assert.equal(normalizeDomain('adtest.netshield.local'), 'adtest.netshield.local');
    assert.equal(normalizeDomain(''), null);
    assert.equal(normalizeDomain('not a valid domain!!'), null);
  });

  it('parses hosts, plain domain, and AdGuard ABP filter formats accurately', () => {
    const sample = `
      # Comment line
      ! AdGuard comment
      127.0.0.1 localhost
      0.0.0.0 ads.example.com # inline comment
      127.0.0.1 tracker.vietnam.vn
      plain-ad.net
      ||adguard-blocked.io^
      ||important-ad.io^$important
      @@||allowed.adguard-blocked.io^
      ||should-ignore-path.com/ads^
      example.com##.banner-ad
    `;
    const { blocked, exceptions } = parseBlocklistContent(sample);
    assert.equal(blocked.has('ads.example.com'), true);
    assert.equal(blocked.has('tracker.vietnam.vn'), true);
    assert.equal(blocked.has('plain-ad.net'), true);
    assert.equal(blocked.has('adguard-blocked.io'), true);
    assert.equal(blocked.has('important-ad.io'), true);
    assert.equal(blocked.has('localhost'), false);
    assert.equal(blocked.has('should-ignore-path.com'), false);
    assert.equal(exceptions.has('allowed.adguard-blocked.io'), true);
  });

  it('matches subdomains and enforces Whitelist > Blacklist > List Exception > Blocklist priority', () => {
    const dir = makeTempDir();
    try {
      const store = new ConfigStore(dir);
      const engine = new FilterEngine(store);
      engine.loadAll();

      // Built-in list blocks doubleclick.net and all subdomains
      const r1 = engine.check('stats.g.doubleclick.net');
      assert.equal(r1.blocked, true);

      // Clean domain allowed
      const r2 = engine.check('example.com');
      assert.equal(r2.blocked, false);

      // Custom Blacklist blocks domain + subdomains
      engine.addBlacklist('annoying.example.org');
      assert.equal(engine.check('annoying.example.org').blocked, true);
      assert.equal(engine.check('sub.annoying.example.org').blocked, true);

      // Custom Whitelist overrides everything (including parent blocked domain)
      engine.addWhitelist('safe.doubleclick.net');
      const r3 = engine.check('safe.doubleclick.net');
      assert.equal(r3.blocked, false);
      assert.equal(r3.reason, 'whitelist');

      // Built-in diagnostic domains
      assert.equal(engine.check('adtest.netshield.local').blocked, true);
      assert.equal(engine.check('status.netshield.local').blocked, false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
