'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('netshield', {
  // Initial state & snapshots
  getState: () => ipcRenderer.invoke('app:getState'),
  refreshNetwork: () => ipcRenderer.invoke('network:refresh'),

  // Core toggles, timed pause & focus mode
  setProtection: (enabled) => ipcRenderer.invoke('dns:setProtection', enabled),
  pauseProtectionFor: (minutes) => ipcRenderer.invoke('dns:pauseFor', minutes),
  resumeTimedPause: () => ipcRenderer.invoke('dns:resumePause'),
  startFocusMode: (minutes) => ipcRenderer.invoke('dns:startFocus', minutes),
  stopFocusMode: () => ipcRenderer.invoke('dns:stopFocus'),
  setWifiShare: (enabled) => ipcRenderer.invoke('dns:setWifiShare', enabled),
  restartDnsServer: () => ipcRenderer.invoke('dns:restart'),

  // System / Windows actions
  relaunchAsAdmin: () => ipcRenderer.invoke('system:relaunchAsAdmin'),
  applyWindowsDns: () => ipcRenderer.invoke('system:applyWindowsDns'),
  restoreWindowsDns: () => ipcRenderer.invoke('system:restoreWindowsDns'),
  flushDnsCache: () => ipcRenderer.invoke('system:flushDnsCache'),
  setNetworkPrivate: (ifIndex) => ipcRenderer.invoke('system:setNetworkPrivate', ifIndex),
  setAutoStart: (enabled) => ipcRenderer.invoke('system:setAutoStart', enabled),
  dismissIpAlert: () => ipcRenderer.invoke('network:dismissIpAlert'),
  copyText: (text) => ipcRenderer.invoke('system:copyText', text),

  // Backup / Restore
  exportConfig: () => ipcRenderer.invoke('config:export'),
  importConfig: () => ipcRenderer.invoke('config:import'),

  // Services, Family Controls & Security
  toggleService: (serviceId, enabled) => ipcRenderer.invoke('services:toggle', serviceId, enabled),
  setSafeSearch: (enabled) => ipcRenderer.invoke('services:setSafeSearch', enabled),
  clearSecurityAlerts: () => ipcRenderer.invoke('security:clearAlerts'),

  // Query logs & stats
  getQueryLog: (filters) => ipcRenderer.invoke('dns:getQueryLog', filters),
  clearLogs: () => ipcRenderer.invoke('dns:clearLogs'),
  clearDnsCache: () => ipcRenderer.invoke('dns:clearCache'),

  // Devices
  renameDevice: (ip, alias) => ipcRenderer.invoke('device:rename', ip, alias),
  setDeviceBypass: (ip, bypassed) => ipcRenderer.invoke('device:setBypass', ip, bypassed),
  updateDeviceRule: (ip, rule) => ipcRenderer.invoke('device:updateRule', ip, rule),
  removeDevice: (ip) => ipcRenderer.invoke('device:remove', ip),

  // Filter rules & blocklists
  testDomain: (domain) => ipcRenderer.invoke('filter:testDomain', domain),
  addBlacklist: (domain) => ipcRenderer.invoke('filter:addBlacklist', domain),
  removeBlacklist: (domain) => ipcRenderer.invoke('filter:removeBlacklist', domain),
  addWhitelist: (domain) => ipcRenderer.invoke('filter:addWhitelist', domain),
  removeWhitelist: (domain) => ipcRenderer.invoke('filter:removeWhitelist', domain),
  toggleBlocklistSource: (id, enabled) => ipcRenderer.invoke('filter:toggleSource', id, enabled),
  addBlocklistSource: (name, url) => ipcRenderer.invoke('filter:addSource', name, url),
  removeBlocklistSource: (id) => ipcRenderer.invoke('filter:removeSource', id),
  updateBlocklistSource: (id) => ipcRenderer.invoke('filter:updateSource', id),
  updateAllBlocklists: () => ipcRenderer.invoke('filter:updateAll'),

  // Local DNS Rewrites & Diagnostics
  addDnsRewrite: (domain, ip) => ipcRenderer.invoke('rewrites:add', domain, ip),
  toggleDnsRewrite: (id, enabled) => ipcRenderer.invoke('rewrites:toggle', id, enabled),
  removeDnsRewrite: (id) => ipcRenderer.invoke('rewrites:remove', id),
  runDiagnostics: () => ipcRenderer.invoke('diagnostics:run'),

  // Settings
  updateSettings: (patch) => ipcRenderer.invoke('settings:update', patch),

  // Window controls
  minimizeToTray: () => ipcRenderer.invoke('window:hideToTray'),
  quitApp: () => ipcRenderer.invoke('app:quit'),
  openExternal: (url) => ipcRenderer.invoke('system:openExternal', url),

  // App Updates (GitHub Releases)
  checkUpdates: () => ipcRenderer.invoke('update:check'),
  downloadUpdate: () => ipcRenderer.invoke('update:download'),
  cancelUpdateDownload: () => ipcRenderer.invoke('update:cancel'),
  installUpdate: () => ipcRenderer.invoke('update:install'),
  openUpdateFolder: () => ipcRenderer.invoke('update:openFolder'),

  // Telegram Remote Control
  saveTelegramConfig: (patch) => ipcRenderer.invoke('telegram:saveConfig', patch),
  testTelegramToken: (token) => ipcRenderer.invoke('telegram:testToken', token),
  generateTelegramPairCode: () => ipcRenderer.invoke('telegram:generatePairCode'),
  addTelegramUser: (chatId, name) => ipcRenderer.invoke('telegram:addUser', chatId, name),
  removeTelegramUser: (chatId) => ipcRenderer.invoke('telegram:removeUser', chatId),
  sendTelegramTest: () => ipcRenderer.invoke('telegram:sendTest'),
  sendTelegramDigestNow: () => ipcRenderer.invoke('telegram:sendDigestNow'),

  // Real-time event subscriptions
  onStateUpdate: (cb) => {
    const handler = (_e, data) => cb(data);
    ipcRenderer.on('app:stateUpdate', handler);
    return () => ipcRenderer.removeListener('app:stateUpdate', handler);
  },
  onStatsTick: (cb) => {
    const handler = (_e, data) => cb(data);
    ipcRenderer.on('app:statsTick', handler);
    return () => ipcRenderer.removeListener('app:statsTick', handler);
  },
  onQueryBatch: (cb) => {
    const handler = (_e, batch) => cb(batch);
    ipcRenderer.on('dns:queryBatch', handler);
    return () => ipcRenderer.removeListener('dns:queryBatch', handler);
  },
  onUpdateProgress: (cb) => {
    const handler = (_e, info) => cb(info);
    ipcRenderer.on('filter:updateProgress', handler);
    return () => ipcRenderer.removeListener('filter:updateProgress', handler);
  },
  onAppUpdateState: (cb) => {
    const handler = (_e, info) => cb(info);
    ipcRenderer.on('update:state', handler);
    return () => ipcRenderer.removeListener('update:state', handler);
  },
  onSecurityAlert: (cb) => {
    const handler = (_e, alert) => cb(alert);
    ipcRenderer.on('security:alert', handler);
    return () => ipcRenderer.removeListener('security:alert', handler);
  },
  onTelegramState: (cb) => {
    const handler = (_e, st) => cb(st);
    ipcRenderer.on('telegram:state', handler);
    return () => ipcRenderer.removeListener('telegram:state', handler);
  },
});
