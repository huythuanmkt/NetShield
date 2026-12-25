'use strict';

const fs = require('fs');
const path = require('path');
const { Worker } = require('worker_threads');
const {
  normalizeDomain,
  parseBlocklistContent,
  pruneRedundantSubdomains,
} = require('./filterWorker');

const TEST_BLOCK_DOMAINS = new Set([
  'adtest.netshield.local',
  'test-ad.netshield.local',
]);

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
    this.lastPrunedCount = 0;
    this._cachedSummary = null;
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

  _pruneSet(set) {
    return pruneRedundantSubdomains(set, this.listExceptions);
  }

  _recomputeSummary() {
    const unique = new Set([
      ...this.builtinBlocked,
      ...this.listBlocked,
      ...this.phishingBlocked,
      ...this.customBlacklist,
    ]);
    for (const w of this.customWhitelist) unique.delete(w);
    this._cachedSummary = {
      totalBlockedRules: unique.size,
      builtinCount: this.builtinBlocked.size,
      subscribedCount: this.listBlocked.size + this.phishingBlocked.size,
      phishingCount: this.phishingBlocked.size,
      customBlacklistCount: this.customBlacklist.size,
      customWhitelistCount: this.customWhitelist.size,
      prunedSubdomainsCount: this.lastPrunedCount,
    };
    return this._cachedSummary;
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

    // Prune redundant subdomains in memory (saves 25-40% RAM on large lists)
    this.lastPrunedCount =
      this._pruneSet(this.listBlocked) +
      this._pruneSet(this.phishingBlocked) +
      this._pruneSet(this.builtinBlocked);

    // 3. Load custom rules
    for (const raw of this.store.get('customBlacklist') || []) {
      const d = normalizeDomain(raw);
      if (d) this.customBlacklist.add(d);
    }
    for (const raw of this.store.get('customWhitelist') || []) {
      const d = normalizeDomain(raw);
      if (d) this.customWhitelist.add(d);
    }

    return this._recomputeSummary();
  }

  /**
   * Non-blocking blocklist reload using a Node.js Worker Thread so large
   * blocklists (100k-300k+ entries) never stall DNS packets or UI rendering.
   */
  loadAllAsync() {
    const sources = this.store.get('blocklistSources') || [];
    const workerSources = sources.map((src) => {
      try {
        const u = new URL(src.url);
        if (u.hostname) this.protectedHosts.add(u.hostname.toLowerCase());
      } catch {
        // ignore
      }
      return {
        id: src.id,
        enabled: Boolean(src.enabled),
        category: src.category || 'ads',
        cachePath: this.store.getListCachePath(src.id),
      };
    });

    let workerPath = path.join(__dirname, 'filterWorker.js');
    if (workerPath.includes('app.asar')) {
      const unpacked = workerPath.replace('app.asar', 'app.asar.unpacked');
      if (fs.existsSync(unpacked)) workerPath = unpacked;
    }

    let defaultBlocklistText = null;
    try {
      if (fs.existsSync(this.defaultBlocklistPath)) {
        defaultBlocklistText = fs.readFileSync(this.defaultBlocklistPath, 'utf8');
      }
    } catch {
      // ignore
    }

    return new Promise((resolve) => {
      try {
        const worker = new Worker(workerPath, {
          workerData: {
            defaultBlocklistText,
            defaultBlocklistPath: this.defaultBlocklistPath,
            sources: workerSources,
            customBlacklist: this.store.get('customBlacklist') || [],
            customWhitelist: this.store.get('customWhitelist') || [],
          },
        });

        worker.once('message', (msg) => {
          this.builtinBlocked = new Set(msg.builtinBlocked || []);
          this.listBlocked = new Set(msg.listBlocked || []);
          this.phishingBlocked = new Set(msg.phishingBlocked || []);
          this.listExceptions = new Set(msg.listExceptions || []);
          this.customBlacklist = new Set(msg.customBlacklist || []);
          this.customWhitelist = new Set(msg.customWhitelist || []);
          this.lastPrunedCount = msg.prunedCount || 0;

          for (const src of sources) {
            if (msg.sourceCounts && msg.sourceCounts[src.id] !== undefined) {
              src.domainCount = msg.sourceCounts[src.id];
            }
          }
          resolve(this._recomputeSummary());
        });

        worker.once('error', () => {
          resolve(this.loadAll());
        });
      } catch {
        resolve(this.loadAll());
      }
    });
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
    this._recomputeSummary();
    return domain;
  }

  removeBlacklist(rawDomain) {
    const domain = normalizeDomain(rawDomain) || String(rawDomain).trim().toLowerCase();
    const black = (this.store.get('customBlacklist') || []).filter((d) => d !== domain);
    this.store.update({ customBlacklist: black });
    this.customBlacklist.delete(domain);
    this._recomputeSummary();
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
    this._recomputeSummary();
    return domain;
  }

  removeWhitelist(rawDomain) {
    const domain = normalizeDomain(rawDomain) || String(rawDomain).trim().toLowerCase();
    const white = (this.store.get('customWhitelist') || []).filter((d) => d !== domain);
    this.store.update({ customWhitelist: white });
    this.customWhitelist.delete(domain);
    this._recomputeSummary();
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
      await this.loadAllAsync();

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
    if (!this._cachedSummary) {
      return this._recomputeSummary();
    }
    return { ...this._cachedSummary };
  }
}

module.exports = {
  FilterEngine,
  normalizeDomain,
  parseBlocklistContent,
  TEST_BLOCK_DOMAINS,
};
