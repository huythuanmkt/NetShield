'use strict';

const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const { app, BrowserWindow, Tray, Menu, ipcMain, clipboard, nativeImage, shell } = require('electron');
const QRCode = require('qrcode');

const { ConfigStore } = require('./config/store');
const { FilterEngine } = require('./dns/filterEngine');
const { DnsServer } = require('./dns/dnsServer');
const { UPSTREAM_PRESETS } = require('./dns/blocklistSources');
const { SetupServer } = require('./web/setupServer');
const { generateAllIcons } = require('./system/iconGenerator');
const { AppUpdater } = require('./system/updater');
const winNet = require('./system/windowsNetwork');
const pkg = require('../package.json');

let mainWindow = null;
let tray = null;
let store = null;
let filterEngine = null;
let dnsServer = null;
let setupServer = null;
let updater = null;

let isQuitting = false;
let hasShownTrayNotice = false;
let networkInfo = null;
let serverError = null;
let systemDnsApplied = false;
let qrDataUrlCache = { url: null, dataUrl: null };
let pendingQueryBatch = [];
let queryFlushTimer = null;
let statsPushTimer = null;
let autoUpdateTimer = null;
let appUpdateCheckTimer = null;

const ASSETS_DIR = path.join(__dirname, '..', 'assets');

// Prevent multiple instances fighting over UDP/TCP port 53
const gotSingleLock = app.requestSingleInstanceLock();
if (!gotSingleLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    showMainWindow();
  });
}

function ensureIcons() {
  if (app.isPackaged) return;
  const required = ['app-icon.png', 'app-icon.ico', 'icon-active.png', 'icon-wifi.png', 'icon-paused.png'];
  const missing = required.some((f) => !fs.existsSync(path.join(ASSETS_DIR, f)));
  if (missing) {
    generateAllIcons(ASSETS_DIR);
  }
}

function getTrayIconPath() {
  const cfg = store ? store.getAll() : {};
  const running = dnsServer && dnsServer.running;
  if (!running || !cfg.protectionEnabled) {
    return path.join(ASSETS_DIR, 'icon-paused.png');
  }
  if (cfg.wifiShareEnabled) {
    return path.join(ASSETS_DIR, 'icon-wifi.png');
  }
  return path.join(ASSETS_DIR, 'icon-active.png');
}

function showMainWindow() {
  if (!mainWindow || mainWindow.isDestroyed()) return;
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.show();
  mainWindow.focus();
}

function getTitleBarOverlayColors(theme) {
  if (theme === 'light') {
    return { color: '#ffffff', symbolColor: '#18181b', height: 40 };
  }
  return { color: '#000000', symbolColor: '#e4e4e7', height: 40 };
}

function applyWindowTheme(theme) {
  if (!mainWindow || mainWindow.isDestroyed()) return;
  const isLight = theme === 'light';
  try {
    mainWindow.setBackgroundColor(isLight ? '#ffffff' : '#000000');
    if (typeof mainWindow.setTitleBarOverlay === 'function') {
      mainWindow.setTitleBarOverlay(getTitleBarOverlayColors(theme));
    }
  } catch {
    // ignore on platforms without titleBarOverlay
  }
}

function createWindow() {
  const theme = (store && store.get('theme')) || 'dark';
  const isLight = theme === 'light';

  mainWindow = new BrowserWindow({
    width: 1200,
    height: 780,
    minWidth: 960,
    minHeight: 640,
    title: 'NetShield DNS — Chặn quảng cáo & Chia sẻ Wi-Fi',
    icon: path.join(ASSETS_DIR, 'app-icon.png'),
    backgroundColor: isLight ? '#ffffff' : '#000000',
    titleBarStyle: 'hidden',
    titleBarOverlay: getTitleBarOverlayColors(theme),
    autoHideMenuBar: true,
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
    },
  });

  mainWindow.loadFile(path.join(__dirname, 'renderer', 'index.html'));

  mainWindow.once('ready-to-show', () => {
    mainWindow.show();
  });

  mainWindow.on('close', (event) => {
    if (!isQuitting && store && store.get('minimizeToTrayOnClose')) {
      event.preventDefault();
      mainWindow.hide();
      if (tray && !hasShownTrayNotice && process.platform === 'win32') {
        hasShownTrayNotice = true;
        try {
          tray.displayBalloon({
            title: 'NetShield DNS vẫn đang hoạt động',
            content: 'Ứng dụng đã thu gọn xuống khay hệ thống để tiếp tục chặn quảng cáo.',
            iconType: 'info',
          });
        } catch {
          // ignore
        }
      }
    }
  });
}

function updateTray() {
  if (!tray || tray.isDestroyed()) return;
  const cfg = store.getAll();
  const running = Boolean(dnsServer && dnsServer.running);
  const blocked = dnsServer ? dnsServer.sessionStats.blockedQueries : 0;
  const lanIp = (networkInfo && networkInfo.primaryIp) || '127.0.0.1';

  const img = nativeImage.createFromPath(getTrayIconPath()).resize({ width: 16, height: 16 });
  tray.setImage(img);

  const statusText = !running
    ? 'Máy chủ DNS chưa chạy'
    : cfg.protectionEnabled
      ? (cfg.wifiShareEnabled ? `Đang bảo vệ PC + Wi-Fi (${lanIp})` : 'Đang bảo vệ máy tính này')
      : 'Đang tạm dừng bộ lọc';

  tray.setToolTip(`NetShield DNS • ${statusText} • Đã chặn ${blocked.toLocaleString('vi-VN')}`);

  const menu = Menu.buildFromTemplate([
    { label: `🛡️ ${statusText}`, enabled: false },
    { type: 'separator' },
    { label: 'Mở giao diện NetShield DNS', click: () => showMainWindow() },
    {
      label: cfg.protectionEnabled ? 'Tạm dừng chặn quảng cáo' : 'Bật chặn quảng cáo DNS',
      click: () => handleToggleProtection(!cfg.protectionEnabled).catch(() => {}),
    },
    {
      label: cfg.wifiShareEnabled ? 'Tắt chia sẻ bộ lọc qua Wi-Fi' : 'Bật chia sẻ bộ lọc qua Wi-Fi',
      click: () => handleToggleWifiShare(!cfg.wifiShareEnabled).catch(() => {}),
    },
    { type: 'separator' },
    {
      label: `Sao chép IP Wi-Fi (${lanIp})`,
      click: () => clipboard.writeText(lanIp),
    },
    {
      label: 'Khôi phục DNS gốc Windows',
      click: () => handleRestoreWindowsDns().catch(() => {}),
    },
    { type: 'separator' },
    {
      label: 'Thoát hoàn toàn (khôi phục DNS)',
      click: () => quitAndCleanup(),
    },
  ]);

  tray.setContextMenu(menu);
}

function createTray() {
  const img = nativeImage.createFromPath(getTrayIconPath()).resize({ width: 16, height: 16 });
  tray = new Tray(img);
  tray.on('click', () => showMainWindow());
  tray.on('double-click', () => showMainWindow());
  updateTray();
}

async function generateSetupQr(url) {
  if (!url) return null;
  if (qrDataUrlCache.url === url && qrDataUrlCache.dataUrl) {
    return qrDataUrlCache.dataUrl;
  }
  try {
    const dataUrl = await QRCode.toDataURL(url, {
      width: 240,
      margin: 1,
      errorCorrectionLevel: 'M',
      color: { dark: '#0f172a', light: '#ffffff' },
    });
    qrDataUrlCache = { url, dataUrl };
    return dataUrl;
  } catch {
    return null;
  }
}

async function buildFullState() {
  const cfg = store.getAll();
  const dashboard = dnsServer.getDashboardData();
  const lanIp = (networkInfo && networkInfo.primaryIp) || '127.0.0.1';
  const setupPort = (setupServer && setupServer.port) || cfg.setupServerPort || 8530;
  const setupUrl = lanIp && lanIp !== '127.0.0.1' ? `http://${lanIp}:${setupPort}` : null;
  const qrDataUrl = await generateSetupQr(setupUrl);

  return {
    config: cfg,
    upstreamPresets: UPSTREAM_PRESETS,
    dashboard,
    network: networkInfo || { isAdmin: winNet.isAdministrator(), primaryIp: '127.0.0.1', lanIps: [] },
    systemDnsApplied,
    hasPendingDnsBackup: Boolean(store.readDnsBackup()),
    serverError,
    setupServer: {
      running: Boolean(setupServer && setupServer.running),
      port: setupPort,
      url: setupUrl,
      qrDataUrl,
    },
    updater: updater ? updater.getState() : null,
  };
}

async function broadcastState() {
  updateTray();
  if (!mainWindow || mainWindow.isDestroyed()) return;
  try {
    const state = await buildFullState();
    mainWindow.webContents.send('app:stateUpdate', state);
  } catch {
    // ignore if renderer is reloading
  }
}

async function startOrRestartDnsServer() {
  const cfg = store.getAll();
  serverError = null;
  try {
    const host = cfg.wifiShareEnabled ? '0.0.0.0' : '127.0.0.1';
    await dnsServer.start({ host, port: cfg.dnsPort || 53 });
    return { ok: true };
  } catch (err) {
    let message = err.message || 'Không thể khởi động máy chủ DNS.';
    if (err.code === 'EACCES') {
      message = `Không đủ quyền mở cổng DNS ${cfg.dnsPort || 53}. Hãy chạy ứng dụng với quyền Quản trị (Administrator).`;
    } else if (err.code === 'EADDRINUSE') {
      const owner = await winNet.checkPort53Owner();
      if (owner && owner.name) {
        message = `Cổng DNS ${cfg.dnsPort || 53} đang bị chiếm bởi tiến trình "${owner.name}" (PID ${owner.pid}). Hãy tắt dịch vụ DNS đó (như ICS/AdGuard/Pi-hole) hoặc đổi cổng trong Cài đặt.`;
      } else {
        message = `Cổng DNS ${cfg.dnsPort || 53} đang được sử dụng bởi một ứng dụng khác trên máy.`;
      }
    }
    serverError = message;
    return { ok: false, error: message };
  }
}

async function handleToggleProtection(enabled) {
  const cfg = store.update({ protectionEnabled: Boolean(enabled) });

  if (cfg.protectionEnabled) {
    if (!dnsServer.running) {
      await startOrRestartDnsServer();
    }
    if (dnsServer.running && cfg.autoSetWindowsDns && winNet.isAdministrator()) {
      try {
        await winNet.enableSystemDns(store, { blockIpv6Leak: cfg.blockIpv6Leak });
        systemDnsApplied = true;
      } catch (err) {
        serverError = err.message;
      }
    }
  } else {
    // Restore original Windows DNS when user pauses local protection so PC never loses internet
    if (systemDnsApplied && winNet.isAdministrator()) {
      try {
        await winNet.restoreSystemDns(store);
        systemDnsApplied = false;
      } catch {
        // ignore
      }
    }
  }

  networkInfo = await winNet.getNetworkInfo();
  await broadcastState();
  return buildFullState();
}

async function handleToggleWifiShare(enabled) {
  const wantShare = Boolean(enabled);
  const cfg = store.update({ wifiShareEnabled: wantShare });

  // Rebind DNS server between 127.0.0.1 and 0.0.0.0
  const startRes = await startOrRestartDnsServer();

  if (wantShare && startRes.ok) {
    try {
      await setupServer.start(cfg.setupServerPort || 8530);
    } catch {
      // Fallback to another port if 8530 is occupied
      try {
        await setupServer.start(0);
      } catch {
        // ignore
      }
    }
    if (cfg.autoManageFirewall && winNet.isAdministrator()) {
      try {
        await winNet.enableWifiFirewall(dnsServer.port, setupServer.port);
      } catch (err) {
        serverError = err.message;
      }
    }
  } else {
    await setupServer.stop();
    if (cfg.autoManageFirewall && winNet.isAdministrator()) {
      try {
        await winNet.disableWifiFirewall();
      } catch {
        // ignore
      }
    }
  }

  networkInfo = await winNet.getNetworkInfo();
  await broadcastState();
  return buildFullState();
}

async function handleApplyWindowsDns() {
  if (!dnsServer.running) {
    const r = await startOrRestartDnsServer();
    if (!r.ok) throw new Error(r.error);
  }
  await winNet.enableSystemDns(store, { blockIpv6Leak: store.get('blockIpv6Leak') });
  systemDnsApplied = true;
  networkInfo = await winNet.getNetworkInfo();
  await broadcastState();
  return { ok: true };
}

async function handleRestoreWindowsDns() {
  await winNet.restoreSystemDns(store);
  systemDnsApplied = false;
  networkInfo = await winNet.getNetworkInfo();
  await broadcastState();
  return { ok: true };
}

function relaunchAsAdmin() {
  if (process.platform !== 'win32') return Promise.resolve({ ok: false, error: 'Chỉ hỗ trợ Windows.' });

  return new Promise((resolve) => {
    const exePath = process.execPath;
    const appPath = app.getAppPath().replace(/[\\/]+$/, '');
    const isPackaged = app.isPackaged;

    const psCmd = isPackaged
      ? `Start-Process -FilePath $env:NS_EXE -Verb RunAs`
      : `$arg = '"' + $env:NS_APP + '"'; Start-Process -FilePath $env:NS_EXE -ArgumentList $arg -WorkingDirectory $env:NS_APP -Verb RunAs`;

    // Release single-instance lock so the elevated instance starts cleanly
    app.releaseSingleInstanceLock();

    const child = spawn(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', psCmd],
      {
        stdio: 'ignore',
        windowsHide: true,
        env: { ...process.env, NS_EXE: exePath, NS_APP: appPath },
      }
    );

    child.on('close', (code) => {
      if (code === 0) {
        resolve({ ok: true });
        setTimeout(() => quitAndCleanup(), 250);
      } else {
        app.requestSingleInstanceLock();
        resolve({ ok: false, cancelled: true });
      }
    });

    child.on('error', (err) => {
      app.requestSingleInstanceLock();
      resolve({ ok: false, error: err.message });
    });
  });
}

async function quitAndCleanup() {
  if (isQuitting) return;
  isQuitting = true;

  if (queryFlushTimer) clearInterval(queryFlushTimer);
  if (statsPushTimer) clearInterval(statsPushTimer);
  if (autoUpdateTimer) clearInterval(autoUpdateTimer);
  if (appUpdateCheckTimer) clearInterval(appUpdateCheckTimer);

  try {
    if (setupServer) await setupServer.stop();
  } catch {
    // ignore
  }
  try {
    if (dnsServer) await dnsServer.stop();
  } catch {
    // ignore
  }

  // Always restore Windows DNS and remove temporary LAN firewall rules on clean exit!
  if (winNet.isAdministrator()) {
    try {
      await winNet.restoreSystemDns(store);
    } catch {
      winNet.restoreSystemDnsSync(store);
    }
    try {
      await winNet.disableWifiFirewall();
    } catch {
      winNet.disableWifiFirewallSync();
    }
  }

  if (store) store.saveNow();
  if (tray && !tray.isDestroyed()) tray.destroy();
  app.quit();
}

function scheduleBackgroundListUpdates() {
  const runIfDue = async () => {
    const cfg = store.getAll();
    if (!cfg.autoUpdateLists) return;
    const intervalMs = (cfg.autoUpdateIntervalHours || 24) * 3600 * 1000;
    const now = Date.now();
    const due = (cfg.blocklistSources || []).some((s) => {
      if (!s.enabled) return false;
      if (!s.lastUpdated) return true;
      return now - new Date(s.lastUpdated).getTime() >= intervalMs;
    });
    if (!due) return;

    try {
      await filterEngine.updateAllEnabledSources((progress) => {
        if (mainWindow && !mainWindow.isDestroyed()) {
          mainWindow.webContents.send('filter:updateProgress', progress);
        }
      });
      await broadcastState();
    } catch {
      // ignore offline background update errors
    }
  };

  // Run first check shortly after boot (non-blocking)
  setTimeout(runIfDue, 3500);
  autoUpdateTimer = setInterval(runIfDue, 60 * 60 * 1000);
}

function registerIpcHandlers() {
  ipcMain.handle('app:getState', async () => buildFullState());

  ipcMain.handle('network:refresh', async () => {
    networkInfo = await winNet.getNetworkInfo();
    await broadcastState();
    return buildFullState();
  });

  ipcMain.handle('dns:setProtection', async (_e, enabled) => handleToggleProtection(enabled));
  ipcMain.handle('dns:setWifiShare', async (_e, enabled) => handleToggleWifiShare(enabled));

  ipcMain.handle('dns:restart', async () => {
    const res = await startOrRestartDnsServer();
    networkInfo = await winNet.getNetworkInfo();
    await broadcastState();
    return { ...res, state: await buildFullState() };
  });

  ipcMain.handle('system:relaunchAsAdmin', () => relaunchAsAdmin());
  ipcMain.handle('system:applyWindowsDns', async () => handleApplyWindowsDns());
  ipcMain.handle('system:restoreWindowsDns', async () => handleRestoreWindowsDns());
  ipcMain.handle('system:flushDnsCache', async () => {
    await winNet.flushWindowsDns();
    dnsServer.cache.clear();
    await broadcastState();
    return { ok: true };
  });
  ipcMain.handle('system:setNetworkPrivate', async (_e, ifIndex) => {
    await winNet.setNetworkProfilePrivate(ifIndex);
    networkInfo = await winNet.getNetworkInfo();
    await broadcastState();
    return { ok: true };
  });
  ipcMain.handle('system:copyText', (_e, text) => {
    clipboard.writeText(String(text || ''));
    return true;
  });

  ipcMain.handle('dns:getQueryLog', (_e, filters) => dnsServer.getQueryLog(filters));
  ipcMain.handle('dns:clearLogs', async () => {
    dnsServer.clearLogsAndStats();
    await broadcastState();
    return { ok: true };
  });
  ipcMain.handle('dns:clearCache', async () => {
    dnsServer.cache.clear();
    await broadcastState();
    return { ok: true };
  });

  ipcMain.handle('device:rename', async (_e, ip, alias) => {
    const aliases = { ...(store.get('deviceAliases') || {}) };
    const clean = String(alias || '').trim();
    if (clean) aliases[ip] = clean;
    else delete aliases[ip];
    store.update({ deviceAliases: aliases });
    await broadcastState();
    return { ok: true };
  });

  ipcMain.handle('device:setBypass', async (_e, ip, bypassed) => {
    const set = new Set(store.get('bypassedDevices') || []);
    if (bypassed) set.add(ip);
    else set.delete(ip);
    store.update({ bypassedDevices: Array.from(set) });
    await broadcastState();
    return { ok: true };
  });

  ipcMain.handle('filter:testDomain', (_e, domain) => filterEngine.check(domain));

  ipcMain.handle('filter:addBlacklist', async (_e, domain) => {
    const d = filterEngine.addBlacklist(domain);
    dnsServer.cache.clear();
    await broadcastState();
    return { ok: true, domain: d };
  });

  ipcMain.handle('filter:removeBlacklist', async (_e, domain) => {
    filterEngine.removeBlacklist(domain);
    dnsServer.cache.clear();
    await broadcastState();
    return { ok: true };
  });

  ipcMain.handle('filter:addWhitelist', async (_e, domain) => {
    const d = filterEngine.addWhitelist(domain);
    dnsServer.cache.clear();
    await broadcastState();
    return { ok: true, domain: d };
  });

  ipcMain.handle('filter:removeWhitelist', async (_e, domain) => {
    filterEngine.removeWhitelist(domain);
    dnsServer.cache.clear();
    await broadcastState();
    return { ok: true };
  });

  ipcMain.handle('filter:toggleSource', async (_e, id, enabled) => {
    const sources = (store.get('blocklistSources') || []).map((s) =>
      s.id === id ? { ...s, enabled: Boolean(enabled) } : s
    );
    store.update({ blocklistSources: sources });
    filterEngine.loadAll();
    dnsServer.cache.clear();
    await broadcastState();
    return { ok: true };
  });

  ipcMain.handle('filter:addSource', async (_e, name, url) => {
    const cleanName = String(name || '').trim();
    const cleanUrl = String(url || '').trim();
    if (!cleanName) throw new Error('Vui lòng nhập tên bộ lọc.');
    let parsed;
    try {
      parsed = new URL(cleanUrl);
    } catch {
      throw new Error('URL bộ lọc không hợp lệ.');
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error('URL bộ lọc phải bắt đầu bằng http:// hoặc https://');
    }

    const id = `custom-${Date.now()}`;
    const sources = [
      ...(store.get('blocklistSources') || []),
      {
        id,
        name: cleanName,
        description: 'Nguồn bộ lọc tùy chỉnh do người dùng thêm.',
        url: cleanUrl,
        enabled: true,
        builtin: false,
        domainCount: 0,
        lastUpdated: null,
        lastError: null,
      },
    ];
    store.update({ blocklistSources: sources });
    try {
      await filterEngine.updateSource(id);
    } catch {
      // Keep source saved even if initial download failed so user can retry
    }
    dnsServer.cache.clear();
    await broadcastState();
    return { ok: true, id };
  });

  ipcMain.handle('filter:removeSource', async (_e, id) => {
    const sources = (store.get('blocklistSources') || []).filter((s) => s.id !== id || s.builtin);
    store.update({ blocklistSources: sources });
    try {
      const cachePath = store.getListCachePath(id);
      if (fs.existsSync(cachePath)) fs.unlinkSync(cachePath);
    } catch {
      // ignore
    }
    filterEngine.loadAll();
    dnsServer.cache.clear();
    await broadcastState();
    return { ok: true };
  });

  ipcMain.handle('filter:updateSource', async (_e, id) => {
    const res = await filterEngine.updateSource(id);
    dnsServer.cache.clear();
    await broadcastState();
    return res;
  });

  ipcMain.handle('filter:updateAll', async () => {
    const results = await filterEngine.updateAllEnabledSources((progress) => {
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.webContents.send('filter:updateProgress', progress);
      }
    });
    dnsServer.cache.clear();
    await broadcastState();
    return results;
  });

  ipcMain.handle('settings:update', async (_e, patch) => {
    const prevPort = store.get('dnsPort');
    const prevSetupPort = store.get('setupServerPort');
    const prevBlockIpv6 = store.get('blockIpv6Leak');
    const cfg = store.update(patch);

    if (patch.theme !== undefined) {
      applyWindowTheme(cfg.theme);
    }

    dnsServer.cache.clear();

    if (patch.dnsPort !== undefined && Number(patch.dnsPort) !== Number(prevPort)) {
      await startOrRestartDnsServer();
      if (cfg.wifiShareEnabled && cfg.autoManageFirewall && winNet.isAdministrator()) {
        await winNet.enableWifiFirewall(dnsServer.port, setupServer.port).catch(() => {});
      }
    }

    if (
      patch.setupServerPort !== undefined &&
      Number(patch.setupServerPort) !== Number(prevSetupPort) &&
      cfg.wifiShareEnabled
    ) {
      await setupServer.start(cfg.setupServerPort).catch(() => {});
      if (cfg.autoManageFirewall && winNet.isAdministrator()) {
        await winNet.enableWifiFirewall(dnsServer.port, setupServer.port).catch(() => {});
      }
    }

    if (
      patch.blockIpv6Leak !== undefined &&
      patch.blockIpv6Leak !== prevBlockIpv6 &&
      systemDnsApplied &&
      winNet.isAdministrator()
    ) {
      await winNet.enableSystemDns(store, { blockIpv6Leak: cfg.blockIpv6Leak }).catch(() => {});
    }

    await broadcastState();
    return buildFullState();
  });

  ipcMain.handle('window:hideToTray', () => {
    if (mainWindow && !mainWindow.isDestroyed()) mainWindow.hide();
    return true;
  });

  ipcMain.handle('app:quit', () => quitAndCleanup());

  // GitHub Auto-Updater IPC
  ipcMain.handle('update:check', async () => updater.checkForUpdates());
  ipcMain.handle('update:download', async () => updater.downloadUpdate());
  ipcMain.handle('update:cancel', () => updater.cancelDownload());
  ipcMain.handle('update:install', async () => {
    // Launch installer only after preparing safe Windows DNS / Firewall restore on quit
    const res = updater.launchInstaller();
    if (res.ok) {
      setTimeout(() => quitAndCleanup(), 350);
    }
    return res;
  });
  ipcMain.handle('system:openExternal', (_e, url) => {
    if (typeof url === 'string' && /^https?:\/\//i.test(url)) {
      shell.openExternal(url);
      return true;
    }
    return false;
  });
}

async function bootstrap() {
  ensureIcons();

  const dataDir = path.join(app.getPath('userData'), 'netshield-data');
  store = new ConfigStore(dataDir);
  filterEngine = new FilterEngine(store);
  filterEngine.loadAll();

  const fastIps = winNet.getFastLocalLanIps();
  networkInfo = {
    isAdmin: winNet.isAdministrator(),
    ssid: null,
    primaryIp: fastIps[0] || '127.0.0.1',
    lanIps: fastIps,
    adapters: [],
    primaryAdapter: null,
    firewallEnabled: false,
  };

  dnsServer = new DnsServer({
    store,
    filterEngine,
    getLocalLanIps: () => (networkInfo && networkInfo.lanIps) || winNet.getFastLocalLanIps(),
  });

  setupServer = new SetupServer({
    store,
    dnsServer,
    getNetworkContext: () => ({
      primaryIp: (networkInfo && networkInfo.primaryIp) || '127.0.0.1',
      ssid: networkInfo && networkInfo.ssid,
    }),
  });

  updater = new AppUpdater({
    currentVersion: pkg.version || app.getVersion(),
    store,
  });

  updater.on('state', (uState) => {
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send('update:state', uState);
    }
  });

  dnsServer.on('query', (entry) => {
    pendingQueryBatch.push(entry);
    if (pendingQueryBatch.length > 100) {
      pendingQueryBatch = pendingQueryBatch.slice(-100);
    }
  });

  registerIpcHandlers();
  createWindow();
  createTray();

  // Start DNS service immediately without blocking window display
  const [startRes, fullNetInfo] = await Promise.all([
    startOrRestartDnsServer(),
    winNet.getNetworkInfo(),
  ]);
  networkInfo = fullNetInfo;
  const cfg = store.getAll();

  if (startRes.ok && cfg.protectionEnabled && cfg.autoSetWindowsDns && winNet.isAdministrator()) {
    try {
      await winNet.enableSystemDns(store, { blockIpv6Leak: cfg.blockIpv6Leak });
      systemDnsApplied = true;
    } catch (err) {
      serverError = err.message;
    }
  }

  if (startRes.ok && cfg.wifiShareEnabled) {
    try {
      await setupServer.start(cfg.setupServerPort || 8530);
    } catch {
      // ignore
    }
    if (cfg.autoManageFirewall && winNet.isAdministrator()) {
      await winNet.enableWifiFirewall(dnsServer.port, setupServer.port).catch(() => {});
    }
  }

  networkInfo = await winNet.getNetworkInfo();
  await broadcastState();

  // Periodic batched query pushes & dashboard stats updates
  queryFlushTimer = setInterval(() => {
    if (pendingQueryBatch.length === 0) return;
    const batch = pendingQueryBatch;
    pendingQueryBatch = [];
    if (mainWindow && !mainWindow.isDestroyed() && mainWindow.isVisible()) {
      mainWindow.webContents.send('dns:queryBatch', batch);
    }
  }, 300);

  statsPushTimer = setInterval(() => {
    updateTray();
    if (mainWindow && !mainWindow.isDestroyed() && mainWindow.isVisible()) {
      broadcastState().catch(() => {});
    }
  }, 2000);

  scheduleBackgroundListUpdates();

  // Auto-check GitHub Releases for app updates (non-blocking)
  const checkAppUpdateIfEnabled = () => {
    if (!store.get('autoCheckAppUpdates')) return;
    updater.checkForUpdates().catch(() => {});
  };
  setTimeout(checkAppUpdateIfEnabled, 6000);
  appUpdateCheckTimer = setInterval(checkAppUpdateIfEnabled, 12 * 60 * 60 * 1000);
}

if (gotSingleLock) {
  app.whenReady().then(bootstrap);
}

app.on('activate', () => {
  if (!mainWindow || mainWindow.isDestroyed()) createWindow();
  else showMainWindow();
});

app.on('before-quit', () => {
  if (!isQuitting) {
    isQuitting = true;
    if (winNet.isAdministrator()) {
      winNet.restoreSystemDnsSync(store);
      winNet.disableWifiFirewallSync();
    }
    if (store) store.saveNow();
  }
});

// Emergency crash-safe DNS restoration
process.on('SIGINT', () => quitAndCleanup());
process.on('SIGTERM', () => quitAndCleanup());
