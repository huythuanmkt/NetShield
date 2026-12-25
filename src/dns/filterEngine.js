'use strict';

const fs = require('fs');
const path = require('path');

const TEST_BLOCK_DOMAINS = new Set([
  'adtest.netshield.local',
  'test-ad.netshield.local',
]);

const DOMAIN_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

function normalizeDomain(input) {
  if (!input || typeof input !== 'string') return null;
  let d = input.trim().toLowerCase();
  // Strip protocol / path if user pasted a URL
  d = d.replace(/^https?:\/\//, '');
  d = d.split(/[/?#]/)[0];
  // Strip port
  d = d.split(':')[0];
  // Strip leading wildcards / dots and trailing dot
  d = d.replace(/^\*\./, '').replace(/^\.+/, '').replace(/\.+$/, '');
  if (!d || d.length > 253) return null;
  if (d === 'localhost' || d.endsWith('.local')) {
    return /^[a-z0-9.-]+$/.test(d) ? d : null;
  }
  if (!DOMAIN_REGEX.test(d)) return null;
  return d;
}

/**
 * Parse a blocklist text in any common format:
 * - Hosts file: "0.0.0.0 ads.example.com" / "127.0.0.1 tracker.net"
 * - Plain domain list / wildcard list: "ads.example.com" / "*.ads.example.com"
 * - AdGuard / ABP DNS syntax: "||ads.example.com^" and "@@||allowed.example.com^"
 */
function parseBlocklistContent(content) {
  const blocked = new Set();
  const exceptions = new Set();

  if (!content || typeof content !== 'string') {
    return { blocked, exceptions };
  }

  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i].trim();
    if (!line) continue;

    // Skip comments & cosmetic/element hiding rules
    const first = line[0];
    if (first === '#' || first === '!' || first === '[' || first === '/') continue;
    if (line.includes('##') || line.includes('#@#') || line.includes('#?#')) continue;

    // Strip inline comments
    const hashIdx = line.indexOf('#');
    if (hashIdx !== -1) {
      line = line.slice(0, hashIdx).trim();
      if (!line) continue;
    }

    // AdGuard / ABP exception rule: @@||domain^
    if (line.startsWith('@@||')) {
      const rest = line.slice(4);
      const caretIdx = rest.indexOf('^');
      if (caretIdx !== -1) {
        const domainPart = rest.slice(0, caretIdx);
        const modPart = rest.slice(caretIdx + 1);
        if (!domainPart.includes('/') && !domainPart.includes('*') && (!modPart || modPart === '$important' || modPart === '$all')) {
          const dom = normalizeDomain(domainPart);
          if (dom) exceptions.add(dom);
        }
      }
      continue;
    }

    // AdGuard / ABP block rule: ||domain^
    if (line.startsWith('||')) {
      const rest = line.slice(2);
      const caretIdx = rest.indexOf('^');
      if (caretIdx !== -1) {
        const domainPart = rest.slice(0, caretIdx);
        const modPart = rest.slice(caretIdx + 1);
        // Only take pure domain rules without paths or complex modifiers
        if (
          !domainPart.includes('/') &&
          !domainPart.includes('*') &&
          (!modPart || modPart === '$important' || modPart === '$all' || modPart === '$document')
        ) {
          const dom = normalizeDomain(domainPart);
          if (dom) blocked.add(dom);
        }
      }
      continue;
    }

    // Skip other ABP rules containing $, /, *, @
    if (line.includes('$') || line.includes('/') || line.includes('@')) continue;

    // Hosts file format: "0.0.0.0 example.com" or "127.0.0.1 example.com"
    const parts = line.split(/\s+/);
    let candidate = null;
    if (parts.length >= 2 && (parts[0] === '0.0.0.0' || parts[0] === '127.0.0.1' || parts[0] === '::' || parts[0] === '::1')) {
      candidate = parts[1];
    } else if (parts.length === 1) {
      candidate = parts[0];
    }

    if (!candidate) continue;
    if (
      candidate === 'localhost' ||
      candidate === 'localhost.localdomain' ||
      candidate === 'broadcasthost' ||
      candidate === 'ip6-localhost' ||
      candidate === 'ip6-loopback' ||
      candidate === '0.0.0.0'
    ) {
      continue;
    }

    const dom = normalizeDomain(candidate);
    if (dom) blocked.add(dom);
  }

  return { blocked, exceptions };
}

class FilterEngine {
  constructor(store, defaultBlocklistPath) {
    this.store = store;
    this.defaultBlocklistPath =
      defaultBlocklistPath || path.join(__dirname, '..', '..', 'data', 'default-blocklist.txt');

    this.builtinBlocked = new Set();
    this.listBlocked = new Set();
    this.phishingBlocked = new Set();
    this.listExceptions = new Set();
    this.customBlacklist = new Set();
    this.customWhitelist = new Set();
    // Protect blocklist update hostnames so updates never self-block
    this.protectedHosts = new Set([
      'raw.githubusercontent.com',
      'adguardteam.github.io',
      'small.oisd.nl',
      'big.oisd.nl',
      'nsfw.oisd.nl',
      'v.firebog.net',
      'phishing.army',
      'cdn.jsdelivr.net',
    ]);
  }

  loadAll() {
    this.builtinBlocked.clear();
    this.listBlocked.clear();
    this.phishingBlocked.clear();
    this.listExceptions.clear();
    this.customBlacklist.clear();
    this.customWhitelist.clear();

    // 1. Always load bundled offline starter list
    try {
      if (fs.existsSync(this.defaultBlocklistPath)) {
        const text = fs.readFileSync(this.defaultBlocklistPath, 'utf8');
        const { blocked } = parseBlocklistContent(text);
        for (const d of blocked) this.builtinBlocked.add(d);
      }
    } catch {
      // ignore if missing
    }

    // 2. Load enabled subscribed blocklists from disk cache
    const sources = this.store.get('blocklistSources') || [];
    for (const src of sources) {
      // Extract source host into protectedHosts so future updates work
      try {
        const u = new URL(src.url);
        if (u.hostname) this.protectedHosts.add(u.hostname.toLowerCase());
      } catch {
        // ignore invalid URL
      }

      if (!src.enabled) continue;
      const cachePath = this.store.getListCachePath(src.id);
      if (!fs.existsSync(cachePath)) continue;

      try {
        const text = fs.readFileSync(cachePath, 'utf8');
        const { blocked, exceptions } = parseBlocklistContent(text);
        if (src.category === 'phishing') {
          for (const d of blocked) this.phishingBlocked.add(d);
        } else {
          for (const d of blocked) this.listBlocked.add(d);
        }
        for (const d of exceptions) this.listExceptions.add(d);
        src.domainCount = blocked.size;
      } catch {
        // ignore bad cache file
      }
    }

    // 3. Load custom rules
    for (const raw of this.store.get('customBlacklist') || []) {
      const d = normalizeDomain(raw);
      if (d) this.customBlacklist.add(d);
    }
    for (const raw of this.store.get('customWhitelist') || []) {
      const d = normalizeDomain(raw);
      if (d) this.customWhitelist.add(d);
    }

    return this.getSummary();
  }

  /**
   * Check whether a domain or any of its parent domains exists in a Set.
   * Returns the matched rule domain, or null.
   */
  _matchInSet(domain, set) {
    if (set.size === 0) return null;
    if (set.has(domain)) return domain;

    let idx = domain.indexOf('.');
    while (idx !== -1) {
      const parent = domain.slice(idx + 1);
      if (!parent.includes('.')) break; // Don't match bare TLDs like ".com"
      if (set.has(parent)) return parent;
      idx = domain.indexOf('.', idx + 1);
    }
    return null;
  }

  /**
   * Evaluate a domain and return detailed decision:
   * { blocked: boolean, reason: string, matchedRule: string | null }
   */
  check(rawDomain) {
    const domain = normalizeDomain(rawDomain);
    if (!domain) {
      return { blocked: false, reason: 'invalid', matchedRule: null };
    }

    // Built-in diagnostic test domain (always blocked when filter runs)
    if (TEST_BLOCK_DOMAINS.has(domain)) {
      return { blocked: true, reason: 'self-test', matchedRule: domain };
    }

    // Never block internal probe or blocklist update hosts
    if (domain === 'status.netshield.local' || this.protectedHosts.has(domain)) {
      return { blocked: false, reason: 'protected', matchedRule: domain };
    }

    // 1. Custom Whitelist has highest priority
    const whiteMatch = this._matchInSet(domain, this.customWhitelist);
    if (whiteMatch) {
      return { blocked: false, reason: 'whitelist', matchedRule: whiteMatch };
    }

    // 2. Custom Blacklist has second priority
    const blackMatch = this._matchInSet(domain, this.customBlacklist);
    if (blackMatch) {
      return { blocked: true, reason: 'blacklist', matchedRule: blackMatch };
    }

    // 3. Subscribed blocklist exceptions (@@||domain^)
    const excMatch = this._matchInSet(domain, this.listExceptions);
    if (excMatch) {
      return { blocked: false, reason: 'list-exception', matchedRule: excMatch };
    }

    // 4. Phishing / Threat Intelligence blocklists (triggers security alert)
    const phishMatch = this._matchInSet(domain, this.phishingBlocked);
    if (phishMatch) {
      return { blocked: true, reason: 'phishing', matchedRule: phishMatch };
    }

    // 5. Subscribed blocklists
    const listMatch = this._matchInSet(domain, this.listBlocked);
    if (listMatch) {
      return { blocked: true, reason: 'blocklist', matchedRule: listMatch };
    }

    // 6. Built-in starter blocklist
    const builtinMatch = this._matchInSet(domain, this.builtinBlocked);
    if (builtinMatch) {
      return { blocked: true, reason: 'builtin', matchedRule: builtinMatch };
    }

    return { blocked: false, reason: 'clean', matchedRule: null };
  }

  isWhitelisted(rawDomain) {
    const domain = normalizeDomain(rawDomain);
    if (!domain) return false;
    return Boolean(this._matchInSet(domain, this.customWhitelist));
  }

  isBlocked(domain) {
    return this.check(domain).blocked;
  }

  addBlacklist(rawDomain) {
    const domain = normalizeDomain(rawDomain);
    if (!domain) throw new Error('Tên miền không hợp lệ.');

    // Remove from whitelist if present
    const white = (this.store.get('customWhitelist') || []).filter((d) => d !== domain);
    const black = new Set(this.store.get('customBlacklist') || []);
    black.add(domain);

    this.store.update({
      customWhitelist: white,
      customBlacklist: Array.from(black).sort(),
    });
    this.customWhitelist.delete(domain);
    this.customBlacklist.add(domain);
    return domain;
  }

  removeBlacklist(rawDomain) {
    const domain = normalizeDomain(rawDomain) || String(rawDomain).trim().toLowerCase();
    const black = (this.store.get('customBlacklist') || []).filter((d) => d !== domain);
    this.store.update({ customBlacklist: black });
    this.customBlacklist.delete(domain);
  }

  addWhitelist(rawDomain) {
    const domain = normalizeDomain(rawDomain);
    if (!domain) throw new Error('Tên miền không hợp lệ.');

    // Remove from custom blacklist if present
    const black = (this.store.get('customBlacklist') || []).filter((d) => d !== domain);
    const white = new Set(this.store.get('customWhitelist') || []);
    white.add(domain);

    this.store.update({
      customBlacklist: black,
      customWhitelist: Array.from(white).sort(),
    });
    this.customBlacklist.delete(domain);
    this.customWhitelist.add(domain);
    return domain;
  }

  removeWhitelist(rawDomain) {
    const domain = normalizeDomain(rawDomain) || String(rawDomain).trim().toLowerCase();
    const white = (this.store.get('customWhitelist') || []).filter((d) => d !== domain);
    this.store.update({ customWhitelist: white });
    this.customWhitelist.delete(domain);
  }

  async updateSource(sourceId) {
    const sources = this.store.get('blocklistSources') || [];
    const src = sources.find((s) => s.id === sourceId);
    if (!src) throw new Error('Không tìm thấy nguồn bộ lọc.');

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 30000);
    try {
      const res = await fetch(src.url, {
        signal: controller.signal,
        headers: { 'User-Agent': 'NetShield-DNS/1.0' },
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status} ${res.statusText}`);
      }
      const text = await res.text();
      const { blocked } = parseBlocklistContent(text);
      if (blocked.size === 0) {
        throw new Error('Không phân tích được tên miền nào từ nguồn này.');
      }

      const cachePath = this.store.getListCachePath(src.id);
      fs.writeFileSync(cachePath, text, 'utf8');

      src.domainCount = blocked.size;
      src.lastUpdated = new Date().toISOString();
      src.lastError = null;
      this.store.update({ blocklistSources: sources });
      this.loadAll();

      return { id: src.id, domainCount: blocked.size, lastUpdated: src.lastUpdated };
    } catch (err) {
      src.lastError = err.name === 'AbortError' ? 'Hết thời gian kết nối (timeout)' : err.message;
      this.store.update({ blocklistSources: sources });
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  async updateAllEnabledSources(onProgress) {
    const sources = (this.store.get('blocklistSources') || []).filter((s) => s.enabled);
    const results = [];
    for (let i = 0; i < sources.length; i++) {
      const src = sources[i];
      if (onProgress) onProgress({ index: i, total: sources.length, source: src });
      try {
        const res = await this.updateSource(src.id);
        results.push({ id: src.id, ok: true, ...res });
      } catch (err) {
        results.push({ id: src.id, ok: false, error: err.message });
      }
    }
    return results;
  }

  getSummary() {
    // Union count estimate (exact unique count across sets)
    const unique = new Set([
      ...this.builtinBlocked,
      ...this.listBlocked,
      ...this.phishingBlocked,
      ...this.customBlacklist,
    ]);
    for (const w of this.customWhitelist) unique.delete(w);
    return {
      totalBlockedRules: unique.size,
      builtinCount: this.builtinBlocked.size,
      subscribedCount: this.listBlocked.size + this.phishingBlocked.size,
      phishingCount: this.phishingBlocked.size,
      customBlacklistCount: this.customBlacklist.size,
      customWhitelistCount: this.customWhitelist.size,
    };
  }
}

module.exports = {
  FilterEngine,
  normalizeDomain,
  parseBlocklistContent,
  TEST_BLOCK_DOMAINS,
};
