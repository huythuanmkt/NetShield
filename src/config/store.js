'use strict';

const fs = require('fs');
const path = require('path');
const { DEFAULT_BLOCKLIST_SOURCES } = require('../dns/blocklistSources');

const DEFAULT_CONFIG = {
  theme: 'dark', // 'dark' (true black) | 'light' (pure white)
  protectionEnabled: true,
  wifiShareEnabled: false,
  autoSetWindowsDns: true,
  autoManageFirewall: true,
  minimizeToTrayOnClose: true,
  autoUpdateLists: true,
  autoUpdateIntervalHours: 24,
  autoCheckAppUpdates: true,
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
  customBlacklist: [],
  customWhitelist: [],
  blocklistSources: DEFAULT_BLOCKLIST_SOURCES.map((s) => ({ ...s })),
  deviceAliases: {}, // { '192.168.1.42': 'iPhone của tôi' }
  bypassedDevices: [], // ['192.168.1.50']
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
          mergedSources.push({ ...def, ...existingMap.get(def.id) });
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
}

module.exports = {
  ConfigStore,
  DEFAULT_CONFIG,
};
