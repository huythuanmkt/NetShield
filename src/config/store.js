'use strict';

const fs = require('fs');
const path = require('path');
const { DEFAULT_BLOCKLIST_SOURCES } = require('../dns/blocklistSources');

const DEFAULT_CONFIG = {
  theme: 'dark', // 'dark' (true black) | 'light' (pure white)
  sidebarCollapsed: false,
  protectionEnabled: true,
  wifiShareEnabled: false,
  autoSetWindowsDns: true,
  autoManageFirewall: true,
  minimizeToTrayOnClose: true,
  autoUpdateLists: true,
  autoUpdateIntervalHours: 24,
  autoCheckAppUpdates: true,
  autoStartWithWindows: false,
  githubToken: '',
  dnsPort: 53,
  setupServerPort: 8530,
  upstreamPreset: 'cloudflare',
  upstreamMode: 'udp', // 'udp' | 'doh'
  customUpstreamPrimary: '1.1.1.1',
  customUpstreamSecondary: '8.8.8.8',
  customDohUrl: 'https://1.1.1.1/dns-query',
  blockResponseMode: 'null', // 'null' (0.0.0.0 / ::) | 'nxdomain'
  blockIpv6Leak: true,
  cnameCloakingEnabled: true,
  blockCanaryDomains: true,
  optimisticCacheEnabled: true,
  globalBlockedServices: ['phishing'],
  focusServices: ['tiktok', 'facebook', 'instagram', 'youtube', 'shopping', 'gaming'],
  safeSearchEnabled: false,
  phishingAlertsEnabled: true,
  lastKnownLanIp: null,
  customBlacklist: [],
  customWhitelist: [],
  dnsRewrites: [], // [{ id, domain: 'router.home', ip: '192.168.1.1', enabled: true }]
  blocklistSources: DEFAULT_BLOCKLIST_SOURCES.map((s) => ({ ...s })),
  deviceAliases: {}, // { '192.168.1.42': 'iPhone của tôi' }
  deviceRules: {}, // { '192.168.1.42': { blockedServices: [], safeSearch: false, schedule: {...} } }
  bypassedDevices: [], // ['192.168.1.50']
  telegram: {
    enabled: false,
    botToken: '',
    allowedUsers: [],
    notifyPhishing: true,
    notifyIpChange: true,
    notifyNewDevice: false,
    dailyDigestEnabled: false,
    dailyDigestTime: '21:00',
    lastDigestDate: null,
  },
  dailyStats: {}, // { '2026-12-25': { total: 0, blocked: 0, allowed: 0 } }
  lifetimeStats: {
    totalQueries: 0,
    blockedQueries: 0,
  },
};

class ConfigStore {
  constructor(dataDir) {
    this.dataDir = dataDir;
    this.configPath = path.join(dataDir, 'config.json');
    this.listsDir = path.join(dataDir, 'lists');
    this.backupPath = path.join(dataDir, 'dns-backup.json');

    fs.mkdirSync(this.dataDir, { recursive: true });
    fs.mkdirSync(this.listsDir, { recursive: true });

    this.state = this._load();
    this._saveTimer = null;
  }

  _load() {
    let loaded = {};
    try {
      if (fs.existsSync(this.configPath)) {
        const raw = fs.readFileSync(this.configPath, 'utf8');
        loaded = JSON.parse(raw);
      }
    } catch {
      loaded = {};
    }

    const merged = {
      ...DEFAULT_CONFIG,
      ...loaded,
      lifetimeStats: {
        ...DEFAULT_CONFIG.lifetimeStats,
        ...(loaded.lifetimeStats || {}),
      },
      deviceAliases: {
        ...(loaded.deviceAliases || {}),
      },
      deviceRules: {
        ...(loaded.deviceRules || {}),
      },
      telegram: {
        ...DEFAULT_CONFIG.telegram,
        ...(loaded.telegram || {}),
        allowedUsers: Array.isArray(loaded.telegram && loaded.telegram.allowedUsers)
          ? loaded.telegram.allowedUsers
          : [],
      },
      globalBlockedServices: Array.isArray(loaded.globalBlockedServices)
        ? loaded.globalBlockedServices
        : [...DEFAULT_CONFIG.globalBlockedServices],
      focusServices: Array.isArray(loaded.focusServices)
        ? loaded.focusServices
        : [...DEFAULT_CONFIG.focusServices],
      dnsRewrites: Array.isArray(loaded.dnsRewrites) ? loaded.dnsRewrites : [],
      dailyStats: loaded.dailyStats && typeof loaded.dailyStats === 'object' ? { ...loaded.dailyStats } : {},
      customBlacklist: Array.isArray(loaded.customBlacklist) ? loaded.customBlacklist : [],
      customWhitelist: Array.isArray(loaded.customWhitelist) ? loaded.customWhitelist : [],
      bypassedDevices: Array.isArray(loaded.bypassedDevices) ? loaded.bypassedDevices : [],
    };

    // Merge default blocklist sources while keeping user edits and custom sources
    if (Array.isArray(loaded.blocklistSources) && loaded.blocklistSources.length > 0) {
      const existingMap = new Map(loaded.blocklistSources.map((s) => [s.id, s]));
      const mergedSources = [];
      for (const def of DEFAULT_BLOCKLIST_SOURCES) {
        if (existingMap.has(def.id)) {
          const saved = existingMap.get(def.id);
          const urlChanged = saved.url && saved.url !== def.url;
          mergedSources.push({
            ...def,
            ...saved,
            // Always keep built-in URL & category up to date on app upgrades
            url: def.url,
            category: def.category || saved.category || 'ads',
            lastError: urlChanged ? null : saved.lastError,
          });
          existingMap.delete(def.id);
        } else {
          mergedSources.push({ ...def });
        }
      }
      for (const custom of existingMap.values()) {
        mergedSources.push(custom);
      }
      merged.blocklistSources = mergedSources;
    } else {
      merged.blocklistSources = DEFAULT_BLOCKLIST_SOURCES.map((s) => ({ ...s }));
    }

    return merged;
  }

  getAll() {
    return this.state;
  }

  get(key) {
    return this.state[key];
  }

  update(patch) {
    Object.assign(this.state, patch);
    this.saveNow();
    return this.state;
  }

  scheduleSave() {
    if (this._saveTimer) return;
    this._saveTimer = setTimeout(() => {
      this._saveTimer = null;
      this.saveNow();
    }, 1500);
  }

  saveNow() {
    if (this._saveTimer) {
      clearTimeout(this._saveTimer);
      this._saveTimer = null;
    }
    try {
      const tmp = `${this.configPath}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), 'utf8');
      fs.renameSync(tmp, this.configPath);
    } catch {
      try {
        fs.writeFileSync(this.configPath, JSON.stringify(this.state, null, 2), 'utf8');
      } catch {
        // Ignore disk write failure on shutdown
      }
    }
  }

  getListCachePath(sourceId) {
    const safe = String(sourceId).replace(/[^a-zA-Z0-9_-]/g, '_');
    return path.join(this.listsDir, `${safe}.txt`);
  }

  readDnsBackup() {
    try {
      if (fs.existsSync(this.backupPath)) {
        return JSON.parse(fs.readFileSync(this.backupPath, 'utf8'));
      }
    } catch {
      // ignore corrupted backup
    }
    return null;
  }

  writeDnsBackup(backupData) {
    fs.writeFileSync(this.backupPath, JSON.stringify(backupData, null, 2), 'utf8');
  }

  clearDnsBackup() {
    try {
      if (fs.existsSync(this.backupPath)) {
        fs.unlinkSync(this.backupPath);
      }
    } catch {
      // ignore
    }
  }

  exportBackup() {
    const s = this.state;
    return {
      app: 'NetShield DNS',
      schemaVersion: 1,
      exportedAt: new Date().toISOString(),
      settings: {
        theme: s.theme,
        sidebarCollapsed: Boolean(s.sidebarCollapsed),
        autoSetWindowsDns: s.autoSetWindowsDns,
        autoManageFirewall: s.autoManageFirewall,
        minimizeToTrayOnClose: s.minimizeToTrayOnClose,
        autoUpdateLists: s.autoUpdateLists,
        autoUpdateIntervalHours: s.autoUpdateIntervalHours,
        autoCheckAppUpdates: s.autoCheckAppUpdates,
        dnsPort: s.dnsPort,
        setupServerPort: s.setupServerPort,
        upstreamPreset: s.upstreamPreset,
        upstreamMode: s.upstreamMode,
        customUpstreamPrimary: s.customUpstreamPrimary,
        customUpstreamSecondary: s.customUpstreamSecondary,
        customDohUrl: s.customDohUrl,
        blockResponseMode: s.blockResponseMode,
        blockIpv6Leak: s.blockIpv6Leak,
        cnameCloakingEnabled: s.cnameCloakingEnabled !== false,
        blockCanaryDomains: s.blockCanaryDomains !== false,
        optimisticCacheEnabled: s.optimisticCacheEnabled !== false,
        globalBlockedServices: [...(s.globalBlockedServices || [])],
        focusServices: [...(s.focusServices || DEFAULT_CONFIG.focusServices)],
        dnsRewrites: JSON.parse(JSON.stringify(s.dnsRewrites || [])),
        safeSearchEnabled: Boolean(s.safeSearchEnabled),
        phishingAlertsEnabled: s.phishingAlertsEnabled !== false,
        customBlacklist: [...(s.customBlacklist || [])],
        customWhitelist: [...(s.customWhitelist || [])],
        blocklistSources: (s.blocklistSources || []).map((src) => ({
          id: src.id,
          name: src.name,
          description: src.description,
          url: src.url,
          category: src.category || 'ads',
          enabled: Boolean(src.enabled),
          builtin: Boolean(src.builtin),
        })),
        deviceAliases: { ...(s.deviceAliases || {}) },
        deviceRules: JSON.parse(JSON.stringify(s.deviceRules || {})),
        bypassedDevices: [...(s.bypassedDevices || [])],
      },
    };
  }

  importBackup(payload) {
    if (!payload || typeof payload !== 'object' || !payload.settings || typeof payload.settings !== 'object') {
      throw new Error('Tệp sao lưu không hợp lệ hoặc bị hỏng.');
    }
    const incoming = payload.settings;
    const patch = {};

    const boolKeys = [
      'sidebarCollapsed',
      'autoSetWindowsDns', 'autoManageFirewall', 'minimizeToTrayOnClose',
      'autoUpdateLists', 'autoCheckAppUpdates', 'blockIpv6Leak',
      'cnameCloakingEnabled', 'blockCanaryDomains', 'optimisticCacheEnabled',
      'safeSearchEnabled', 'phishingAlertsEnabled',
    ];
    for (const k of boolKeys) {
      if (typeof incoming[k] === 'boolean') patch[k] = incoming[k];
    }

    const strKeys = [
      'theme', 'upstreamPreset', 'upstreamMode', 'customUpstreamPrimary',
      'customUpstreamSecondary', 'customDohUrl', 'blockResponseMode',
    ];
    for (const k of strKeys) {
      if (typeof incoming[k] === 'string' && incoming[k].trim()) patch[k] = incoming[k].trim();
    }

    if (Number.isInteger(incoming.dnsPort) && incoming.dnsPort >= 1 && incoming.dnsPort <= 65535) {
      patch.dnsPort = incoming.dnsPort;
    }
    if (Number.isInteger(incoming.setupServerPort) && incoming.setupServerPort >= 1024 && incoming.setupServerPort <= 65535) {
      patch.setupServerPort = incoming.setupServerPort;
    }
    if (Array.isArray(incoming.globalBlockedServices)) {
      patch.globalBlockedServices = incoming.globalBlockedServices.filter((x) => typeof x === 'string');
    }
    if (Array.isArray(incoming.focusServices)) {
      patch.focusServices = incoming.focusServices.filter((x) => typeof x === 'string');
    }
    if (Array.isArray(incoming.dnsRewrites)) {
      patch.dnsRewrites = incoming.dnsRewrites.filter(
        (r) => r && typeof r.domain === 'string' && typeof r.ip === 'string'
      );
    }
    if (Array.isArray(incoming.customBlacklist)) {
      patch.customBlacklist = incoming.customBlacklist.filter((x) => typeof x === 'string');
    }
    if (Array.isArray(incoming.customWhitelist)) {
      patch.customWhitelist = incoming.customWhitelist.filter((x) => typeof x === 'string');
    }
    if (Array.isArray(incoming.bypassedDevices)) {
      patch.bypassedDevices = incoming.bypassedDevices.filter((x) => typeof x === 'string');
    }
    if (incoming.deviceAliases && typeof incoming.deviceAliases === 'object' && !Array.isArray(incoming.deviceAliases)) {
      patch.deviceAliases = { ...incoming.deviceAliases };
    }
    if (incoming.deviceRules && typeof incoming.deviceRules === 'object' && !Array.isArray(incoming.deviceRules)) {
      patch.deviceRules = JSON.parse(JSON.stringify(incoming.deviceRules));
    }
    if (Array.isArray(incoming.blocklistSources) && incoming.blocklistSources.length > 0) {
      const existingById = new Map((this.state.blocklistSources || []).map((s) => [s.id, s]));
      const merged = [];
      for (const s of incoming.blocklistSources) {
        if (!s || !s.id || !s.url) continue;
        const prev = existingById.get(s.id) || {};
        merged.push({
          ...prev,
          id: String(s.id),
          name: String(s.name || prev.name || 'Bộ lọc'),
          description: String(s.description || prev.description || ''),
          url: String(s.url),
          category: s.category || prev.category || 'ads',
          enabled: Boolean(s.enabled),
          builtin: Boolean(prev.builtin || s.builtin),
          domainCount: prev.domainCount || 0,
          lastUpdated: prev.lastUpdated || null,
          lastError: null,
        });
      }
      if (merged.length > 0) patch.blocklistSources = merged;
    }

    return this.update(patch);
  }
}

module.exports = {
  ConfigStore,
  DEFAULT_CONFIG,
};
