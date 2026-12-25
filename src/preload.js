'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('netshield', {
  // Initial state & snapshots
  getState: () => ipcRenderer.invoke('app:getState'),
  refreshNetwork: () => ipcRenderer.invoke('network:refresh'),

  // Core toggles
  setProtection: (enabled) => ipcRenderer.invoke('dns:setProtection', enabled),
  setWifiShare: (enabled) => ipcRenderer.invoke('dns:setWifiShare', enabled),
  restartDnsServer: () => ipcRenderer.invoke('dns:restart'),

  // System / Windows actions
  relaunchAsAdmin: () => ipcRenderer.invoke('system:relaunchAsAdmin'),
  applyWindowsDns: () => ipcRenderer.invoke('system:applyWindowsDns'),
  restoreWindowsDns: () => ipcRenderer.invoke('system:restoreWindowsDns'),
  flushDnsCache: () => ipcRenderer.invoke('system:flushDnsCache'),
  setNetworkPrivate: (ifIndex) => ipcRenderer.invoke('system:setNetworkPrivate', ifIndex),
  copyText: (text) => ipcRenderer.invoke('system:copyText', text),

  // Query logs & stats
  getQueryLog: (filters) => ipcRenderer.invoke('dns:getQueryLog', filters),
  clearLogs: () => ipcRenderer.invoke('dns:clearLogs'),
  clearDnsCache: () => ipcRenderer.invoke('dns:clearCache'),

  // Devices
  renameDevice: (ip, alias) => ipcRenderer.invoke('device:rename', ip, alias),
  setDeviceBypass: (ip, bypassed) => ipcRenderer.invoke('device:setBypass', ip, bypassed),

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

  // Real-time event subscriptions
  onStateUpdate: (cb) => {
    const handler = (_e, data) => cb(data);
    ipcRenderer.on('app:stateUpdate', handler);
    return () => ipcRenderer.removeListener('app:stateUpdate', handler);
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
});
