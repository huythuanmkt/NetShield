'use strict';

const dgram = require('dgram');
const net = require('net');
const { EventEmitter } = require('events');
const dnsPacket = require('dns-packet');
const { UPSTREAM_PRESETS } = require('./blocklistSources');
const {
  matchBlockedService,
  getSafeSearchIp,
  isScheduleActiveNow,
} = require('./serviceCatalog');

const RCODE_NOERROR = 0;
const RCODE_SERVFAIL = 2;
const RCODE_NXDOMAIN = 3;
const RCODE_REFUSED = 5;

// Browser/OS DNS-bypass canary domains (RFC-mandated NXDOMAIN tells Firefox/iOS to respect local DNS)
const CANARY_DOMAINS = new Set([
  'use-application-dns.net',
  'mask.icloud.com',
  'mask-h2.icloud.com',
  'mask-api.icloud.com',
]);

// Conservative estimate of average ad/tracker payload saved per blocked DNS request
const ESTIMATED_BYTES_PER_BLOCK = 18 * 1024;

function getLocalDateKey(ts = Date.now()) {
  const d = new Date(ts);
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

function normalizeIp(ip) {
  if (!ip) return '127.0.0.1';
  if (ip.startsWith('::ffff:')) return ip.slice(7);
  return ip;
}

function isLoopbackIp(ip) {
  const clean = normalizeIp(ip);
  return clean === '::1' || clean.startsWith('127.');
}

function isPrivateLanIp(ip) {
  const clean = normalizeIp(ip);
  if (isLoopbackIp(clean)) return true;

  // IPv6 link-local / unique local
  const lower = clean.toLowerCase();
  if (lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) {
    return true;
  }

  // IPv4 private ranges (RFC 1918 + link-local 169.254.0.0/16 + CGNAT 100.64.0.0/10)
  const parts = clean.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

class DnsCache {
  constructor(maxEntries = 5000) {
    this.maxEntries = maxEntries;
    this.map = new Map();
    this.hits = 0;
    this.staleHits = 0;
    this.negativeHits = 0;
    this.misses = 0;
  }

  get(key, { allowStale = true } = {}) {
    const entry = this.map.get(key);
    if (!entry) {
      this.misses++;
      return null;
    }
    const now = Date.now();
    if (now > entry.staleUntil) {
      this.map.delete(key);
      this.misses++;
      return null;
    }
    const isStale = now > entry.freshUntil;
    if (isStale && (!allowStale || entry.isNegative)) {
      this.map.delete(key);
      this.misses++;
      return null;
    }
    // LRU refresh
    this.map.delete(key);
    this.map.set(key, entry);
    this.hits++;
    if (isStale) this.staleHits++;
    if (entry.isNegative) this.negativeHits++;
    return {
      buffer: entry.buffer,
      stale: isStale,
      isNegative: entry.isNegative,
    };
  }

  set(key, buffer, ttlSec, { isNegative = false, optimisticGraceSec = 1800 } = {}) {
    const clampedTtl = isNegative
      ? Math.max(15, Math.min(ttlSec || 45, 60))
      : Math.max(20, Math.min(ttlSec || 60, 600));
    if (this.map.has(key)) {
      this.map.delete(key);
    } else if (this.map.size >= this.maxEntries) {
      const oldestKey = this.map.keys().next().value;
      this.map.delete(oldestKey);
    }
    const now = Date.now();
    const freshUntil = now + clampedTtl * 1000;
    const staleUntil = isNegative ? freshUntil : freshUntil + optimisticGraceSec * 1000;
    this.map.set(key, {
      buffer,
      freshUntil,
      staleUntil,
      isNegative,
    });
  }

  clear() {
    this.map.clear();
  }

  getStats() {
    return {
      size: this.map.size,
      maxEntries: this.maxEntries,
      hits: this.hits,
      staleHits: this.staleHits,
      negativeHits: this.negativeHits,
      misses: this.misses,
    };
  }
}

/**
 * Persistent multiplexed UDP upstream pool: reuses one UDP socket per upstream
 * instead of allocating/closing a new socket on every DNS lookup.
 */
class UpstreamUdpPool {
  constructor() {
    this.pools = new Map(); // "ip:port" -> { socket, pending: Map<txId, {resolve, reject, timer, origId}>, nextId }
  }

  _getPool(ip, port) {
    const key = `${ip}:${port}`;
    let pool = this.pools.get(key);
    if (pool) return pool;

    const socket = dgram.createSocket('udp4');
    pool = {
      key,
      ip,
      port,
      socket,
      pending: new Map(),
      nextId: Math.floor(Math.random() * 60000) + 1,
    };

    socket.on('message', (resp) => {
      if (resp.length < 2) return;
      const txId = resp.readUInt16BE(0);
      const req = pool.pending.get(txId);
      if (!req) return;
      pool.pending.delete(txId);
      clearTimeout(req.timer);
      const out = Buffer.from(resp);
      out.writeUInt16BE(req.origId, 0);
      req.resolve(out);
    });

    const resetPool = (err) => {
      this.pools.delete(key);
      for (const req of pool.pending.values()) {
        clearTimeout(req.timer);
        req.reject(err || new Error('Upstream UDP socket closed'));
      }
      pool.pending.clear();
      try {
        socket.close();
      } catch {
        // ignore
      }
    };

    socket.on('error', resetPool);
    socket.on('close', () => {
      if (this.pools.get(key) === pool) this.pools.delete(key);
    });

    this.pools.set(key, pool);
    return pool;
  }

  query(rawMsg, ip, port = 53, timeoutMs = 2500) {
    return new Promise((resolve, reject) => {
      if (!rawMsg || rawMsg.length < 2) {
        return reject(new Error('Invalid DNS packet'));
      }
      const pool = this._getPool(ip, port);
      const origId = rawMsg.readUInt16BE(0);

      // Pick a free 16-bit transaction ID
      let txId = pool.nextId;
      let attempts = 0;
      do {
        txId = (txId % 65534) + 1;
        attempts++;
      } while (pool.pending.has(txId) && attempts < 100);
      pool.nextId = txId;

      const outBuf = Buffer.from(rawMsg);
      outBuf.writeUInt16BE(txId, 0);

      const timer = setTimeout(() => {
        if (pool.pending.delete(txId)) {
          reject(new Error(`UDP upstream timeout (${ip})`));
        }
      }, timeoutMs);

      pool.pending.set(txId, { resolve, reject, timer, origId });

      pool.socket.send(outBuf, port, ip, (err) => {
        if (err && pool.pending.delete(txId)) {
          clearTimeout(timer);
          reject(err);
        }
      });
    });
  }

  closeAll() {
    for (const pool of this.pools.values()) {
      for (const req of pool.pending.values()) {
        clearTimeout(req.timer);
        req.reject(new Error('DNS server stopped'));
      }
      pool.pending.clear();
      try {
        pool.socket.close();
      } catch {
        // ignore
      }
    }
    this.pools.clear();
  }
}

class DnsServer extends EventEmitter {
  constructor({ store, filterEngine, getLocalLanIps, vendorLookup }) {
    super();
    this.store = store;
    this.filterEngine = filterEngine;
    this.getLocalLanIps = getLocalLanIps || (() => []);
    this.vendorLookup = vendorLookup || null;

    this.udp4 = null;
    this.udp6 = null;
    this.tcp4 = null;
    this.running = false;
    this.bindHost = '127.0.0.1';
    this.port = 53;
    this.pausedUntil = null;
    this.focusUntil = null;

    this.cache = new DnsCache(5000);
    this.udpPool = new UpstreamUdpPool();
    this._refreshingKeys = new Set();
    this.queryLog = [];
    this.maxLogs = 500;
    this.logSeq = 0;

    this.sessionStats = {
      totalQueries: 0,
      blockedQueries: 0,
      allowedQueries: 0,
      cachedQueries: 0,
      startedAt: null,
    };

    this.devices = new Map(); // ip -> { ip, totalQueries, blockedQueries, allowedQueries, lastSeen, isLocal }
    this.topBlocked = new Map(); // domain -> count
    this.topAllowed = new Map(); // domain -> count
    this.timeBuckets = new Map(); // minuteEpoch -> { ts, allowed, blocked }
  }

  getUpstreamConfig() {
    const cfg = this.store.getAll();
    const preset = UPSTREAM_PRESETS[cfg.upstreamPreset];
    if (preset) {
      return {
        mode: cfg.upstreamMode === 'doh' ? 'doh' : 'udp',
        primary: preset.primary,
        secondary: preset.secondary,
        dohUrl: preset.dohUrl,
      };
    }
    return {
      mode: cfg.upstreamMode === 'doh' ? 'doh' : 'udp',
      primary: cfg.customUpstreamPrimary || '1.1.1.1',
      secondary: cfg.customUpstreamSecondary || '8.8.8.8',
      dohUrl: cfg.customDohUrl || 'https://1.1.1.1/dns-query',
    };
  }

  async start({ host, port } = {}) {
    if (this.running) {
      await this.stop();
    }

    const cfg = this.store.getAll();
    this.bindHost = host || (cfg.wifiShareEnabled ? '0.0.0.0' : '127.0.0.1');
    this.port = port !== undefined ? port : cfg.dnsPort || 53;

    // Start UDP IPv4
    this.udp4 = dgram.createSocket({ type: 'udp4', reuseAddr: true });
    this.udp4.on('message', (msg, rinfo) => {
      this._handlePacket(msg, rinfo.address, (responseBuf) => {
        if (!this.udp4 || !responseBuf) return;
        this.udp4.send(responseBuf, rinfo.port, rinfo.address, () => {});
      });
    });

    await new Promise((resolve, reject) => {
      const onError = (err) => {
        this.udp4.removeListener('listening', onListening);
        reject(err);
      };
      const onListening = () => {
        this.udp4.removeListener('error', onError);
        const addr = this.udp4.address();
        this.port = addr.port;
        resolve();
      };
      this.udp4.once('error', onError);
      this.udp4.once('listening', onListening);
      this.udp4.bind(this.port, this.bindHost);
    });

    // Attach runtime error handler after bind
    this.udp4.on('error', (err) => {
      this.emit('error', err);
    });

    // Start TCP IPv4 (for large responses / TCP DNS fallback)
    this.tcp4 = net.createServer((socket) => {
      this._handleTcpConnection(socket);
    });
    await new Promise((resolve, reject) => {
      const onError = (err) => {
        this.tcp4.removeListener('listening', onListening);
        reject(err);
      };
      const onListening = () => {
        this.tcp4.removeListener('error', onError);
        resolve();
      };
      this.tcp4.once('error', onError);
      this.tcp4.once('listening', onListening);
      this.tcp4.listen(this.port, this.bindHost);
    }).catch((err) => {
      // If TCP bind fails while UDP succeeded, clean up UDP and rethrow
      try {
        this.udp4.close();
      } catch {
        // ignore
      }
      this.udp4 = null;
      this.tcp4 = null;
      throw err;
    });

    this.tcp4.on('error', (err) => {
      this.emit('error', err);
    });

    // Best-effort IPv6 loopback listener (::1) so Windows IPv6 DNS queries are also filtered
    try {
      this.udp6 = dgram.createSocket({ type: 'udp6', ipv6Only: true });
      this.udp6.on('message', (msg, rinfo) => {
        this._handlePacket(msg, rinfo.address, (responseBuf) => {
          if (!this.udp6 || !responseBuf) return;
          this.udp6.send(responseBuf, rinfo.port, rinfo.address, () => {});
        });
      });
      await new Promise((resolve, reject) => {
        this.udp6.once('error', reject);
        this.udp6.once('listening', resolve);
        this.udp6.bind(this.port, '::1');
      });
      this.udp6.on('error', () => {});
    } catch {
      if (this.udp6) {
        try {
          this.udp6.close();
        } catch {
          // ignore
        }
        this.udp6 = null;
      }
    }

    this.running = true;
    this.sessionStats.startedAt = Date.now();
    this.emit('status', this.getStatus());
    return this.getStatus();
  }

  async stop() {
    this.running = false;
    const closers = [];

    if (this.udp4) {
      const sock = this.udp4;
      this.udp4 = null;
      closers.push(new Promise((r) => {
        try {
          sock.close(r);
        } catch {
          r();
        }
      }));
    }
    if (this.udp6) {
      const sock = this.udp6;
      this.udp6 = null;
      closers.push(new Promise((r) => {
        try {
          sock.close(r);
        } catch {
          r();
        }
      }));
    }
    if (this.tcp4) {
      const srv = this.tcp4;
      this.tcp4 = null;
      closers.push(new Promise((r) => {
        try {
          srv.close(r);
        } catch {
          r();
        }
      }));
    }

    await Promise.all(closers);
    this.udpPool.closeAll();
    this._refreshingKeys.clear();
    this.emit('status', this.getStatus());
  }

  _handleTcpConnection(socket) {
    let buffer = Buffer.alloc(0);
    socket.setTimeout(5000, () => socket.destroy());
    socket.on('error', () => {});

    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      // Guard against oversized abusive TCP frames
      if (buffer.length > 65535) {
        socket.destroy();
        return;
      }

      while (buffer.length >= 2) {
        const msgLen = buffer.readUInt16BE(0);
        if (buffer.length < msgLen + 2) break;

        const packetBuf = buffer.subarray(2, 2 + msgLen);
        buffer = buffer.subarray(2 + msgLen);

        this._handlePacket(packetBuf, socket.remoteAddress, (responseBuf) => {
          if (!responseBuf || socket.destroyed) return;
          const lenPrefix = Buffer.allocUnsafe(2);
          lenPrefix.writeUInt16BE(responseBuf.length, 0);
          socket.write(Buffer.concat([lenPrefix, responseBuf]));
        });
      }
    });
  }

  _isClientAllowed(clientIp) {
    const clean = normalizeIp(clientIp);
    const localIps = this.getLocalLanIps();
    if (isLoopbackIp(clean) || localIps.includes(clean)) {
      return true;
    }
    const wifiShareEnabled = Boolean(this.store.get('wifiShareEnabled'));
    if (!wifiShareEnabled) {
      return false;
    }
    return isPrivateLanIp(clean);
  }

  _buildRefusedResponse(query) {
    const rd = (query.flags || 0) & dnsPacket.RECURSION_DESIRED;
    return dnsPacket.encode({
      id: query.id,
      type: 'response',
      flags: dnsPacket.RECURSION_AVAILABLE | rd | RCODE_REFUSED,
      questions: query.questions || [],
      answers: [],
    });
  }

  _buildServfailResponse(query) {
    const rd = (query.flags || 0) & dnsPacket.RECURSION_DESIRED;
    return dnsPacket.encode({
      id: query.id,
      type: 'response',
      flags: dnsPacket.RECURSION_AVAILABLE | rd | RCODE_SERVFAIL,
      questions: query.questions || [],
      answers: [],
    });
  }

  _buildLocalProbeResponse(query, question) {
    const rd = (query.flags || 0) & dnsPacket.RECURSION_DESIRED;
    const lanIps = this.getLocalLanIps();
    const targetIp = lanIps[0] || '127.0.0.1';
    const answers = [];
    if (question.type === 'A') {
      answers.push({
        type: 'A',
        class: 'IN',
        name: question.name,
        ttl: 10,
        data: targetIp,
      });
    }
    return dnsPacket.encode({
      id: query.id,
      type: 'response',
      flags: dnsPacket.RECURSION_AVAILABLE | rd | RCODE_NOERROR,
      questions: [question],
      answers,
    });
  }

  _buildBlockedResponse(query, question) {
    const rd = (query.flags || 0) & dnsPacket.RECURSION_DESIRED;
    const mode = this.store.get('blockResponseMode') || 'null';

    if (mode === 'nxdomain') {
      return dnsPacket.encode({
        id: query.id,
        type: 'response',
        flags: dnsPacket.RECURSION_AVAILABLE | rd | RCODE_NXDOMAIN,
        questions: [question],
        answers: [],
        authorities: [
          {
            type: 'SOA',
            class: 'IN',
            name: question.name,
            ttl: 60,
            data: {
              mname: 'ns.netshield.local',
              rname: 'hostmaster.netshield.local',
              serial: 1,
              refresh: 3600,
              retry: 600,
              expire: 86400,
              minimum: 60,
            },
          },
        ],
      });
    }

    // Standard NULL-IP blocking (AdGuard/Pi-hole recommended mode: instant fail on clients)
    const answers = [];
    if (question.type === 'A') {
      answers.push({
        type: 'A',
        class: 'IN',
        name: question.name,
        ttl: 60,
        data: '0.0.0.0',
      });
    } else if (question.type === 'AAAA') {
      answers.push({
        type: 'AAAA',
        class: 'IN',
        name: question.name,
        ttl: 60,
        data: '::',
      });
    }

    return dnsPacket.encode({
      id: query.id,
      type: 'response',
      flags: dnsPacket.RECURSION_AVAILABLE | rd | RCODE_NOERROR,
      questions: [question],
      answers,
    });
  }

  _buildSafeSearchResponse(query, question, safeIp) {
    const rd = (query.flags || 0) & dnsPacket.RECURSION_DESIRED;
    const answers = [];
    if (question.type === 'A') {
      answers.push({
        type: 'A',
        class: 'IN',
        name: question.name,
        ttl: 60,
        data: safeIp,
      });
    }
    // For AAAA / HTTPS queries, return empty NOERROR so IPv6/HTTPS RR cannot bypass SafeSearch
    return dnsPacket.encode({
      id: query.id,
      type: 'response',
      flags: dnsPacket.RECURSION_AVAILABLE | rd | RCODE_NOERROR,
      questions: [question],
      answers,
    });
  }

  _buildNxdomainResponse(query, question) {
    const rd = (query.flags || 0) & dnsPacket.RECURSION_DESIRED;
    return dnsPacket.encode({
      id: query.id,
      type: 'response',
      flags: dnsPacket.RECURSION_AVAILABLE | rd | RCODE_NXDOMAIN,
      questions: [question],
      answers: [],
      authorities: [
        {
          type: 'SOA',
          class: 'IN',
          name: question.name,
          ttl: 60,
          data: {
            mname: 'ns.netshield.local',
            rname: 'hostmaster.netshield.local',
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 60,
          },
        },
      ],
    });
  }

  _buildRewriteResponse(query, question, targetIp) {
    const rd = (query.flags || 0) & dnsPacket.RECURSION_DESIRED;
    const answers = [];
    const isV4 = net.isIPv4(targetIp);
    const isV6 = net.isIPv6(targetIp);

    if (question.type === 'A' && isV4) {
      answers.push({
        type: 'A',
        class: 'IN',
        name: question.name,
        ttl: 60,
        data: targetIp,
      });
    } else if (question.type === 'AAAA' && isV6) {
      answers.push({
        type: 'AAAA',
        class: 'IN',
        name: question.name,
        ttl: 60,
        data: targetIp,
      });
    }

    return dnsPacket.encode({
      id: query.id,
      type: 'response',
      flags: dnsPacket.RECURSION_AVAILABLE | rd | RCODE_NOERROR,
      questions: [question],
      answers,
    });
  }

  _findDnsRewrite(domain, cfg) {
    const list = cfg.dnsRewrites;
    if (!Array.isArray(list) || list.length === 0) return null;
    for (const item of list) {
      if (!item || item.enabled === false) continue;
      const d = String(item.domain || '').trim().toLowerCase().replace(/\.+$/, '');
      if (d && d === domain && item.ip && (net.isIPv4(item.ip) || net.isIPv6(item.ip))) {
        return item;
      }
    }
    return null;
  }

  setPausedUntil(timestampMs) {
    this.pausedUntil = timestampMs && timestampMs > Date.now() ? timestampMs : null;
  }

  isTimedPaused() {
    if (!this.pausedUntil) return false;
    if (Date.now() >= this.pausedUntil) {
      this.pausedUntil = null;
      this.emit('pause-expired');
      return false;
    }
    return true;
  }

  setFocusUntil(timestampMs) {
    this.focusUntil = timestampMs && timestampMs > Date.now() ? timestampMs : null;
  }

  isFocusActive() {
    if (!this.focusUntil) return false;
    if (Date.now() >= this.focusUntil) {
      this.focusUntil = null;
      this.emit('focus-expired');
      return false;
    }
    return true;
  }

  _evaluatePolicy(deviceKey, domain, cfg, nowDate = new Date()) {
    const deviceRules = cfg.deviceRules || {};
    const devRule = deviceRules[deviceKey] || null;
    const schedule = devRule && devRule.schedule ? devRule.schedule : null;
    const scheduleActive = isScheduleActiveNow(schedule, nowDate);

    // 1. Per-device full bedtime/focus lockout
    if (scheduleActive && schedule && schedule.mode === 'block_all') {
      return {
        action: 'block',
        reason: 'schedule-bedtime',
        matchedRule: `${schedule.start}–${schedule.end}`,
      };
    }

    // 2. SafeSearch enforcement (Global or Per-device)
    const enforceSafeSearch = Boolean(cfg.safeSearchEnabled) || Boolean(devRule && devRule.safeSearch);
    if (enforceSafeSearch) {
      const safeIp = getSafeSearchIp(domain);
      if (safeIp) {
        return { action: 'safesearch', safeIp };
      }
    }

    // 3. Respect Custom Whitelist before service/focus blocking
    if (typeof this.filterEngine.isWhitelisted === 'function' && this.filterEngine.isWhitelisted(domain)) {
      return { action: 'allow' };
    }

    // 4. Focus Mode (Pomodoro) distraction blocking
    const focusOn = this.isFocusActive();
    if (focusOn) {
      const focusSvcs = Array.isArray(cfg.focusServices) && cfg.focusServices.length > 0
        ? cfg.focusServices
        : ['tiktok', 'facebook', 'instagram', 'youtube', 'shopping', 'gaming'];
      const focusMatch = matchBlockedService(domain, focusSvcs);
      if (focusMatch) {
        return {
          action: 'block',
          reason: 'focus-mode',
          matchedRule: focusMatch.serviceName,
        };
      }
    }

    // 5. Service & Category blocking (Global + Per-device)
    const activeServices = new Set(Array.isArray(cfg.globalBlockedServices) ? cfg.globalBlockedServices : []);
    if (devRule && Array.isArray(devRule.blockedServices) && devRule.blockedServices.length > 0) {
      const scheduleControlsServices = Boolean(schedule && schedule.enabled && schedule.mode === 'services');
      if (!scheduleControlsServices || scheduleActive) {
        for (const sid of devRule.blockedServices) activeServices.add(sid);
      }
    }

    if (activeServices.size > 0) {
      const svcMatch = matchBlockedService(domain, Array.from(activeServices));
      if (svcMatch) {
        return {
          action: 'block',
          reason: svcMatch.serviceId === 'phishing' ? 'phishing' : `service:${svcMatch.serviceId}`,
          matchedRule: svcMatch.matchedRule,
          serviceName: svcMatch.serviceName,
        };
      }
    }

    return { action: 'continue' };
  }

  _inspectCnameCloaking(decoded, deviceKey, cfg) {
    if (!decoded || !Array.isArray(decoded.answers) || decoded.answers.length === 0) {
      return null;
    }
    for (const ans of decoded.answers) {
      if (ans.type !== 'CNAME' || !ans.data) continue;
      const target = String(ans.data).toLowerCase().replace(/\.+$/, '');
      if (!target) continue;

      const policy = this._evaluatePolicy(deviceKey, target, cfg);
      if (policy.action === 'block') {
        return {
          blocked: true,
          reason: policy.reason === 'phishing' ? 'phishing' : 'cname-cloak',
          matchedRule: target,
        };
      }

      const verdict = this.filterEngine.check(target);
      if (verdict.blocked) {
        return {
          blocked: true,
          reason: verdict.reason === 'phishing' ? 'phishing' : 'cname-cloak',
          matchedRule: target,
        };
      }
    }
    return null;
  }

  _cacheUpstreamResponse(cacheKey, upstreamResp, decoded) {
    try {
      const dec = decoded || dnsPacket.decode(upstreamResp);
      const rcode = (dec.flags || 0) & 0x0f;
      if (rcode === RCODE_NOERROR && dec.answers && dec.answers.length > 0) {
        let minTtl = 120;
        for (const ans of dec.answers) {
          if (typeof ans.ttl === 'number' && ans.ttl > 0 && ans.ttl < minTtl) {
            minTtl = ans.ttl;
          }
        }
        this.cache.set(cacheKey, upstreamResp, minTtl, { isNegative: false });
      } else if (rcode === RCODE_NXDOMAIN) {
        // Negative caching (45s) avoids repeated upstream lookups for non-existent domains
        this.cache.set(cacheKey, upstreamResp, 45, { isNegative: true });
      }
    } catch {
      // ignore exotic RR
    }
  }

  _refreshCacheInBackground(cacheKey, rawMsg) {
    if (this._refreshingKeys.has(cacheKey)) return;
    this._refreshingKeys.add(cacheKey);
    this._forwardUpstream(rawMsg)
      .then((resp) => {
        this._cacheUpstreamResponse(cacheKey, resp);
      })
      .catch(() => {})
      .finally(() => {
        this._refreshingKeys.delete(cacheKey);
      });
  }

  async _handlePacket(rawMsg, remoteAddress, reply) {
    const startTime = Date.now();
    let query;
    try {
      query = dnsPacket.decode(rawMsg);
    } catch {
      return; // Ignore malformed packet
    }

    const clientIp = normalizeIp(remoteAddress);

    // Enforce LAN-only access control
    if (!this._isClientAllowed(clientIp)) {
      reply(this._buildRefusedResponse(query));
      return;
    }

    const question = query.questions && query.questions[0];
    if (!question || !question.name) {
      reply(this._buildServfailResponse(query));
      return;
    }

    const domain = String(question.name).toLowerCase().replace(/\.+$/, '');
    const qtype = question.type || 'A';

    // Special local verification hostname for the mobile QR setup page
    if (domain === 'status.netshield.local') {
      const resp = this._buildLocalProbeResponse(query, question);
      reply(resp);
      this._recordQuery({
        clientIp,
        domain,
        qtype,
        status: 'allowed',
        reason: 'local-probe',
        matchedRule: domain,
        latencyMs: Date.now() - startTime,
      });
      return;
    }

    const cfg = this.store.getAll();

    // 0. Local Custom DNS Rewrites (e.g. router.home -> 192.168.1.1)
    const rewrite = this._findDnsRewrite(domain, cfg);
    if (rewrite) {
      reply(this._buildRewriteResponse(query, question, rewrite.ip));
      this._recordQuery({
        clientIp,
        domain,
        qtype,
        status: 'rewrite',
        reason: 'rewrite',
        matchedRule: rewrite.ip,
        latencyMs: Date.now() - startTime,
      });
      return;
    }

    const localIps = this.getLocalLanIps();
    const isLocalClient = isLoopbackIp(clientIp) || localIps.includes(clientIp);
    const deviceKey = isLocalClient ? '127.0.0.1' : clientIp;

    const bypassedDevices = cfg.bypassedDevices || [];
    const isDeviceBypassed = bypassedDevices.includes(deviceKey);
    const timedPaused = this.isTimedPaused();
    const shouldFilter = Boolean(cfg.protectionEnabled) && !timedPaused && !isDeviceBypassed;

    // 0.5 Canary Domains Guard (prevents Firefox DoH & Apple iCloud Private Relay bypassing Wi-Fi DNS)
    if (shouldFilter && cfg.blockCanaryDomains !== false && CANARY_DOMAINS.has(domain)) {
      reply(this._buildNxdomainResponse(query, question));
      this._recordQuery({
        clientIp,
        domain,
        qtype,
        status: 'blocked',
        reason: 'canary-guard',
        matchedRule: domain,
        latencyMs: Date.now() - startTime,
      });
      return;
    }

    let isExplicitWhitelisted = false;

    // 1. Evaluate Per-Device Schedules, SafeSearch, Focus Mode, and Blocked Services
    if (shouldFilter) {
      const policy = this._evaluatePolicy(deviceKey, domain, cfg);
      if (policy.action === 'allow') {
        isExplicitWhitelisted = true;
      } else if (policy.action === 'block') {
        const blockedBuf = this._buildBlockedResponse(query, question);
        reply(blockedBuf);
        this._recordQuery({
          clientIp,
          domain,
          qtype,
          status: 'blocked',
          reason: policy.reason,
          matchedRule: policy.matchedRule,
          latencyMs: Date.now() - startTime,
        });
        if (policy.reason === 'phishing') {
          this.emit('phishing-alert', {
            clientIp: deviceKey,
            isLocal: isLocalClient,
            domain,
            matchedRule: policy.matchedRule,
            timestamp: Date.now(),
          });
        }
        return;
      } else if (policy.action === 'safesearch') {
        const safeBuf = this._buildSafeSearchResponse(query, question, policy.safeIp);
        reply(safeBuf);
        this._recordQuery({
          clientIp,
          domain,
          qtype,
          status: 'safesearch',
          reason: 'safesearch',
          matchedRule: policy.safeIp,
          latencyMs: Date.now() - startTime,
        });
        return;
      }

      // 2. Check Ad & Phishing Filter Engine
      if (!isExplicitWhitelisted) {
        const verdict = this.filterEngine.check(domain);
        if (verdict.blocked) {
          const blockedBuf = this._buildBlockedResponse(query, question);
          reply(blockedBuf);
          this._recordQuery({
            clientIp,
            domain,
            qtype,
            status: 'blocked',
            reason: verdict.reason,
            matchedRule: verdict.matchedRule,
            latencyMs: Date.now() - startTime,
          });
          if (verdict.reason === 'phishing') {
            this.emit('phishing-alert', {
              clientIp: deviceKey,
              isLocal: isLocalClient,
              domain,
              matchedRule: verdict.matchedRule,
              timestamp: Date.now(),
            });
          }
          return;
        }
      }
    }

    // 3. Check Optimistic + Negative LRU DNS Cache
    const cacheKey = `${domain}:${qtype}`;
    const allowStale = cfg.optimisticCacheEnabled !== false;
    const cached = this.cache.get(cacheKey, { allowStale });
    if (cached) {
      const out = Buffer.from(cached.buffer);
      out.writeUInt16BE(query.id, 0);
      reply(out);
      if (cached.stale) {
        this._refreshCacheInBackground(cacheKey, rawMsg);
      }
      this._recordQuery({
        clientIp,
        domain,
        qtype,
        status: isDeviceBypassed ? 'bypassed' : 'cached',
        reason: cached.stale ? 'cache-optimistic' : (cached.isNegative ? 'cache-negative' : 'cache'),
        matchedRule: null,
        latencyMs: Date.now() - startTime,
      });
      return;
    }

    // 4. Forward to Upstream DNS (UDP Pool or DoH) + CNAME Cloaking Inspection
    try {
      const upstreamResp = await this._forwardUpstream(rawMsg);
      let decoded = null;
      try {
        decoded = dnsPacket.decode(upstreamResp);
      } catch {
        decoded = null;
      }

      // Inspect CNAME chain for cloaked trackers/ads/phishing
      if (shouldFilter && !isExplicitWhitelisted && cfg.cnameCloakingEnabled !== false && decoded) {
        const cnameHit = this._inspectCnameCloaking(decoded, deviceKey, cfg);
        if (cnameHit && cnameHit.blocked) {
          reply(this._buildBlockedResponse(query, question));
          this._recordQuery({
            clientIp,
            domain,
            qtype,
            status: 'blocked',
            reason: cnameHit.reason,
            matchedRule: cnameHit.matchedRule,
            latencyMs: Date.now() - startTime,
          });
          if (cnameHit.reason === 'phishing') {
            this.emit('phishing-alert', {
              clientIp: deviceKey,
              isLocal: isLocalClient,
              domain,
              matchedRule: cnameHit.matchedRule,
              timestamp: Date.now(),
            });
          }
          return;
        }
      }

      this._cacheUpstreamResponse(cacheKey, upstreamResp, decoded);

      reply(upstreamResp);
      this._recordQuery({
        clientIp,
        domain,
        qtype,
        status: isDeviceBypassed ? 'bypassed' : 'allowed',
        reason: isDeviceBypassed ? 'device-bypass' : (cfg.protectionEnabled ? 'clean' : 'paused'),
        matchedRule: null,
        latencyMs: Date.now() - startTime,
      });
    } catch (err) {
      reply(this._buildServfailResponse(query));
      this._recordQuery({
        clientIp,
        domain,
        qtype,
        status: 'error',
        reason: err.message || 'upstream-error',
        matchedRule: null,
        latencyMs: Date.now() - startTime,
      });
    }
  }

  _parseUpstreamHostPort(addr) {
    const str = String(addr || '1.1.1.1').trim();
    const parts = str.split(':');
    if (parts.length === 2 && /^\d+$/.test(parts[1])) {
      return { host: parts[0], port: Number(parts[1]) };
    }
    return { host: str, port: 53 };
  }

  async _forwardUpstream(rawMsg) {
    const upstream = this.getUpstreamConfig();
    const primary = this._parseUpstreamHostPort(upstream.primary);
    const secondary = this._parseUpstreamHostPort(upstream.secondary);

    if (upstream.mode === 'doh' && upstream.dohUrl) {
      try {
        return await this._queryDoh(rawMsg, upstream.dohUrl);
      } catch {
        // Fallback to UDP primary if DoH temporarily fails
        return await this._queryUdp(rawMsg, primary.host, primary.port);
      }
    }

    try {
      return await this._queryUdp(rawMsg, primary.host, primary.port);
    } catch {
      if (upstream.secondary && upstream.secondary !== upstream.primary) {
        return await this._queryUdp(rawMsg, secondary.host, secondary.port);
      }
      throw new Error('Upstream DNS timeout');
    }
  }

  _queryUdp(rawMsg, upstreamIp, upstreamPort = 53, timeoutMs = 2500) {
    return this.udpPool.query(rawMsg, upstreamIp, upstreamPort, timeoutMs);
  }

  async _queryDoh(rawMsg, dohUrl, timeoutMs = 3000) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(dohUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/dns-message',
          Accept: 'application/dns-message',
        },
        body: rawMsg,
        signal: controller.signal,
      });
      if (!res.ok) {
        throw new Error(`DoH HTTP ${res.status}`);
      }
      const ab = await res.arrayBuffer();
      return Buffer.from(ab);
    } finally {
      clearTimeout(timer);
    }
  }

  _recordQuery({ clientIp, domain, qtype, status, reason, matchedRule, latencyMs }) {
    const now = Date.now();
    const isBlocked = status === 'blocked';
    const isCached = status === 'cached';

    this.sessionStats.totalQueries++;
    if (isBlocked) this.sessionStats.blockedQueries++;
    else this.sessionStats.allowedQueries++;
    if (isCached) this.sessionStats.cachedQueries++;

    // Update persistent lifetime counters & 30-day daily history
    const lifetime = this.store.get('lifetimeStats');
    lifetime.totalQueries = (lifetime.totalQueries || 0) + 1;
    if (isBlocked) lifetime.blockedQueries = (lifetime.blockedQueries || 0) + 1;

    const dailyStats = this.store.get('dailyStats');
    const dateKey = getLocalDateKey(now);
    if (!dailyStats[dateKey]) {
      dailyStats[dateKey] = { total: 0, blocked: 0, allowed: 0 };
      // Keep max 35 days of daily history
      const keys = Object.keys(dailyStats).sort();
      while (keys.length > 35) {
        const oldest = keys.shift();
        delete dailyStats[oldest];
      }
    }
    dailyStats[dateKey].total++;
    if (isBlocked) dailyStats[dateKey].blocked++;
    else dailyStats[dateKey].allowed++;

    this.store.scheduleSave();

    // Per-device tracking
    const localIps = this.getLocalLanIps();
    const isLocal = isLoopbackIp(clientIp) || localIps.includes(clientIp);
    const deviceKey = isLocal ? '127.0.0.1' : clientIp;
    let dev = this.devices.get(deviceKey);
    let isBrandNewRemote = false;
    if (!dev) {
      dev = {
        ip: deviceKey,
        isLocal,
        totalQueries: 0,
        blockedQueries: 0,
        allowedQueries: 0,
        lastSeen: now,
      };
      this.devices.set(deviceKey, dev);
      if (!isLocal) isBrandNewRemote = true;
    }
    dev.totalQueries++;
    if (isBlocked) dev.blockedQueries++;
    else dev.allowedQueries++;
    dev.lastSeen = now;

    if (isBrandNewRemote) {
      const aliases = this.store.get('deviceAliases') || {};
      const vendorInfo = this.vendorLookup ? this.vendorLookup.getByIp(deviceKey) : null;
      this.emit('new-device', {
        ip: deviceKey,
        vendor: vendorInfo ? vendorInfo.vendor : null,
        name: aliases[deviceKey] || (vendorInfo && vendorInfo.vendor ? `${vendorInfo.vendor} (${deviceKey})` : `Thiết bị (${deviceKey})`),
      });
    }

    // Top domains
    if (isBlocked && domain !== 'adtest.netshield.local') {
      this.topBlocked.set(domain, (this.topBlocked.get(domain) || 0) + 1);
    } else if (!isBlocked && domain !== 'status.netshield.local') {
      this.topAllowed.set(domain, (this.topAllowed.get(domain) || 0) + 1);
    }

    // Time-series bucket (1-minute resolution, keep last 60 minutes)
    const minuteTs = Math.floor(now / 60000) * 60000;
    let bucket = this.timeBuckets.get(minuteTs);
    if (!bucket) {
      bucket = { ts: minuteTs, allowed: 0, blocked: 0 };
      this.timeBuckets.set(minuteTs, bucket);
      const cutoff = minuteTs - 60 * 60000;
      for (const k of this.timeBuckets.keys()) {
        if (k < cutoff) this.timeBuckets.delete(k);
      }
    }
    if (isBlocked) bucket.blocked++;
    else bucket.allowed++;

    // Ring buffer log
    const entry = {
      id: ++this.logSeq,
      timestamp: now,
      clientIp: deviceKey,
      isLocal,
      domain,
      qtype,
      status,
      reason,
      matchedRule,
      latencyMs,
    };
    this.queryLog.unshift(entry);
    if (this.queryLog.length > this.maxLogs) {
      this.queryLog.length = this.maxLogs;
    }

    this.emit('query', entry);
  }

  hasRecentQueriesFrom(ip, withinMs = 120000) {
    const clean = normalizeIp(ip);
    const dev = this.devices.get(clean);
    if (!dev) return false;
    return Date.now() - dev.lastSeen <= withinMs;
  }

  removeDevice(ip) {
    const clean = normalizeIp(ip);
    if (!clean || isLoopbackIp(clean)) {
      throw new Error('Không thể xóa máy tính chủ hiện tại khỏi danh sách.');
    }
    this.devices.delete(clean);
    return true;
  }

  clearLogsAndStats() {
    this.queryLog = [];
    this.topBlocked.clear();
    this.topAllowed.clear();
    this.timeBuckets.clear();
    this.devices.clear();
    this.sessionStats = {
      totalQueries: 0,
      blockedQueries: 0,
      allowedQueries: 0,
      cachedQueries: 0,
      startedAt: this.running ? Date.now() : null,
    };
  }

  getStatus() {
    return {
      running: this.running,
      bindHost: this.bindHost,
      port: this.port,
      ipv6Active: Boolean(this.udp6),
      cache: this.cache.getStats(),
    };
  }

  getDashboardData() {
    const aliases = this.store.get('deviceAliases') || {};
    const deviceRules = this.store.get('deviceRules') || {};
    const bypassed = new Set(this.store.get('bypassedDevices') || []);
    const now = Date.now();
    const nowDate = new Date(now);

    // Include devices seen in traffic + any devices that have saved rules or aliases
    const allIps = new Set(this.devices.keys());
    for (const ip of Object.keys(deviceRules)) allIps.add(ip);
    for (const ip of Object.keys(aliases)) allIps.add(ip);

    const devicesList = Array.from(allIps)
      .map((ip) => {
        const d = this.devices.get(ip) || {
          ip,
          isLocal: ip === '127.0.0.1',
          totalQueries: 0,
          blockedQueries: 0,
          allowedQueries: 0,
          lastSeen: 0,
        };
        const vendorInfo = !d.isLocal && this.vendorLookup ? this.vendorLookup.getByIp(d.ip) : null;
        const rule = deviceRules[d.ip] || null;
        const scheduleActive = Boolean(rule && isScheduleActiveNow(rule.schedule, nowDate));
        const defaultName = d.isLocal
          ? 'Máy tính này (PC)'
          : vendorInfo && vendorInfo.vendor
            ? `${vendorInfo.vendor} (${d.ip})`
            : `Thiết bị (${d.ip})`;

        return {
          ...d,
          name: d.isLocal ? 'Máy tính này (PC)' : (aliases[d.ip] || defaultName),
          hasCustomAlias: Boolean(aliases[d.ip]),
          vendor: vendorInfo ? vendorInfo.vendor : null,
          mac: vendorInfo ? vendorInfo.mac : null,
          isRandomizedMac: Boolean(vendorInfo && vendorInfo.isRandomized),
          bypassed: bypassed.has(d.ip),
          active: d.lastSeen > 0 && now - d.lastSeen < 180000,
          rule,
          scheduleActive,
        };
      })
      .sort((a, b) => {
        if (a.isLocal && !b.isLocal) return -1;
        if (!a.isLocal && b.isLocal) return 1;
        return b.lastSeen - a.lastSeen;
      });

    // Build continuous last 20-minute timeline for smooth chart
    const currentMin = Math.floor(now / 60000) * 60000;
    const timeline = [];
    for (let i = 19; i >= 0; i--) {
      const ts = currentMin - i * 60000;
      const b = this.timeBuckets.get(ts);
      timeline.push({
        ts,
        allowed: b ? b.allowed : 0,
        blocked: b ? b.blocked : 0,
      });
    }

    const topBlockedList = Array.from(this.topBlocked.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 8)
      .map(([domain, count]) => ({ domain, count }));

    const daily7 = this.getDailyHistory(7);
    const daily30 = this.getDailyHistory(30);
    const lifetime = this.store.get('lifetimeStats') || {};

    return {
      status: this.getStatus(),
      sessionStats: { ...this.sessionStats },
      lifetimeStats: {
        ...lifetime,
        estimatedSavedBytes: (lifetime.blockedQueries || 0) * ESTIMATED_BYTES_PER_BLOCK,
      },
      filterSummary: this.filterEngine.getSummary(),
      devices: devicesList,
      timeline,
      daily7,
      daily30,
      topBlocked: topBlockedList,
    };
  }

  getDailyHistory(days = 7) {
    const dailyStats = this.store.get('dailyStats') || {};
    const out = [];
    const today = new Date();
    for (let i = days - 1; i >= 0; i--) {
      const d = new Date(today.getFullYear(), today.getMonth(), today.getDate() - i);
      const key = getLocalDateKey(d.getTime());
      const rec = dailyStats[key] || { total: 0, blocked: 0, allowed: 0 };
      out.push({
        date: key,
        label: `${String(d.getDate()).padStart(2, '0')}/${String(d.getMonth() + 1).padStart(2, '0')}`,
        total: rec.total || 0,
        blocked: rec.blocked || 0,
        allowed: rec.allowed || 0,
        savedBytes: (rec.blocked || 0) * ESTIMATED_BYTES_PER_BLOCK,
      });
    }
    return out;
  }

  getQueryLog({ search = '', status = 'all', clientIp = 'all', limit = 200 } = {}) {
    const q = search.trim().toLowerCase();
    const out = [];
    for (let i = 0; i < this.queryLog.length; i++) {
      const item = this.queryLog[i];
      if (status === 'blocked' && item.status !== 'blocked') continue;
      if (status === 'allowed' && item.status === 'blocked') continue;
      if (clientIp !== 'all' && item.clientIp !== clientIp) continue;
      if (q && !item.domain.includes(q) && !item.clientIp.includes(q)) continue;
      out.push(item);
      if (out.length >= limit) break;
    }
    return out;
  }
}

module.exports = {
  DnsServer,
  DnsCache,
  UpstreamUdpPool,
  CANARY_DOMAINS,
  ESTIMATED_BYTES_PER_BLOCK,
  isPrivateLanIp,
  isLoopbackIp,
  normalizeIp,
};
