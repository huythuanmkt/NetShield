'use strict';

const fs = require('fs');
const net = require('net');
const path = require('path');
const { spawn } = require('child_process');
const { app, BrowserWindow, Tray, Menu, ipcMain, clipboard, nativeImage, shell, dialog } = require('electron');
const QRCode = require('qrcode');

const { ConfigStore } = require('./config/store');
const { FilterEngine, normalizeDomain } = require('./dns/filterEngine');
const { DnsServer } = require('./dns/dnsServer');
const { UPSTREAM_PRESETS } = require('./dns/blocklistSources');
const { getPublicServiceCatalog } = require('./dns/serviceCatalog');
const { SetupServer } = require('./web/setupServer');
const { generateAllIcons } = require('./system/iconGenerator');
const { AppUpdater } = require('./system/updater');
const { VendorLookup } = require('./system/vendorLookup');
const { TelegramController } = require('./system/telegramBot');
const { runFullDiagnostics } = require('./system/diagnostics');
const winStartup = require('./system/windowsStartup');
const winNet = require('./system/windowsNetwork');
const pkg = require('../package.json');

const START_MINIMIZED = process.argv.includes('--minimized');

let mainWindow = null;
let tray = null;
let store = null;
let filterEngine = null;
let dnsServer = null;
let setupServer = null;
let updater = null;
let vendorLookup = null;
let telegramBot = null;

let isQuitting = false;
let hasShownTrayNotice = false;
let networkInfo = null;
let serverError = null;
let systemDnsApplied = false;
let qrDataUrlCache = { url: null, dataUrl: null };
let pendingQueryBatch = [];
let queryFlushTimer = null;
let statsPushTimer = null;
let trayRefreshTimer = null;
let autoUpdateTimer = null;
let appUpdateCheckTimer = null;
let pauseResumeTimer = null;
let focusExpireTimer = null;
let dailyDigestTimer = null;
let ipWatchTimer = null;
let autoStartEnabled = false;
let ipChangeAlert = null;
let securityAlerts = [];
const phishingAlertCooldown = new Map();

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
  const timedPaused = dnsServer && dnsServer.isTimedPaused();
  if (!running || !cfg.protectionEnabled || timedPaused) {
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
    if (!START_MINIMIZED) {
      mainWindow.show();
    }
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

function formatCountdown(ms) {
  const totalSec = Math.max(0, Math.ceil(ms / 1000));
  const min = Math.floor(totalSec / 60);
  const sec = totalSec % 60;
  return `${String(min).padStart(2, '0')}:${String(sec).padStart(2, '0')}`;
}

function updateTray() {
  if (!tray || tray.isDestroyed()) return;
  const cfg = store.getAll();
  const running = Boolean(dnsServer && dnsServer.running);
  const timedPaused = Boolean(dnsServer && dnsServer.isTimedPaused());
  const focusActive = Boolean(dnsServer && dnsServer.isFocusActive());
  const pauseRemaining = timedPaused ? Math.max(0, dnsServer.pausedUntil - Date.now()) : 0;
  const focusRemaining = focusActive ? Math.max(0, dnsServer.focusUntil - Date.now()) : 0;
  const blocked = dnsServer ? dnsServer.sessionStats.blockedQueries : 0;
  const lanIp = (networkInfo && networkInfo.primaryIp) || '127.0.0.1';

  const img = nativeImage.createFromPath(getTrayIconPath()).resize({ width: 16, height: 16 });
  tray.setImage(img);

  const statusText = !running
    ? 'Máy chủ DNS chưa chạy'
    : timedPaused
      ? `Tạm dừng (còn ${formatCountdown(pauseRemaining)})`
      : focusActive
        ? `Chế độ Tập trung (còn ${formatCountdown(focusRemaining)})`
        : cfg.protectionEnabled
          ? (cfg.wifiShareEnabled ? `Đang bảo vệ PC + Wi-Fi (${lanIp})` : 'Đang bảo vệ máy tính này')
          : 'Đang tạm dừng bộ lọc';

  tray.setToolTip(`NetShield DNS • ${statusText} • Đã chặn ${blocked.toLocaleString('vi-VN')}`);

  const pauseMenuItems = timedPaused
    ? [
        {
          label: `▶ Tiếp tục bảo vệ ngay (còn ${formatCountdown(pauseRemaining)})`,
          click: () => resumeFromTimedPause().catch(() => {}),
        },
      ]
    : [
        {
          label: 'Tạm dừng nhanh',
          submenu: [
            { label: 'Tạm dừng 5 phút', click: () => pauseProtectionFor(5).catch(() => {}) },
            { label: 'Tạm dừng 15 phút', click: () => pauseProtectionFor(15).catch(() => {}) },
            { label: 'Tạm dừng 30 phút', click: () => pauseProtectionFor(30).catch(() => {}) },
          ],
        },
      ];

  const focusMenuItems = focusActive
    ? [
        {
          label: `⏹️ Tắt chế độ Tập trung (còn ${formatCountdown(focusRemaining)})`,
          click: () => stopFocusMode(false).catch(() => {}),
        },
      ]
    : [
        {
          label: 'Chế độ Tập trung (Focus)',
          submenu: [
            { label: 'Tập trung 30 phút', click: () => startFocusMode(30).catch(() => {}) },
            { label: 'Tập trung 60 phút', click: () => startFocusMode(60).catch(() => {}) },
            { label: 'Tập trung 120 phút', click: () => startFocusMode(120).catch(() => {}) },
          ],
        },
      ];

  const menu = Menu.buildFromTemplate([
    { label: `🛡️ ${statusText}`, enabled: false },
    { type: 'separator' },
    { label: 'Mở giao diện NetShield DNS', click: () => showMainWindow() },
    {
      label: cfg.protectionEnabled && !timedPaused ? 'Tắt chặn quảng cáo DNS' : 'Bật chặn quảng cáo DNS',
      click: () => handleToggleProtection(!(cfg.protectionEnabled && !timedPaused)).catch(() => {}),
    },
    ...pauseMenuItems,
    ...focusMenuItems,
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

  const timedPaused = Boolean(dnsServer && dnsServer.isTimedPaused());
  const focusActive = Boolean(dnsServer && dnsServer.isFocusActive());
  return {
    config: cfg,
    upstreamPresets: UPSTREAM_PRESETS,
    serviceCatalog: getPublicServiceCatalog(),
    dashboard,
    network: networkInfo || { isAdmin: winNet.isAdministrator(), primaryIp: '127.0.0.1', lanIps: [] },
    systemDnsApplied,
    autoStartEnabled,
    pausedUntil: timedPaused ? dnsServer.pausedUntil : null,
    focusUntil: focusActive ? dnsServer.focusUntil : null,
    ipChangeAlert,
    securityAlerts: securityAlerts.slice(0, 10),
    hasPendingDnsBackup: Boolean(store.readDnsBackup()),
    serverError,
    setupServer: {
      running: Boolean(setupServer && setupServer.running),
      port: setupPort,
      url: setupUrl,
      qrDataUrl,
    },
    updater: updater ? updater.getState() : null,
    telegram: telegramBot ? telegramBot.getState() : null,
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

async function pauseProtectionFor(minutes) {
  const mins = Math.max(1, Math.min(180, Number(minutes) || 5));
  if (pauseResumeTimer) {
    clearTimeout(pauseResumeTimer);
    pauseResumeTimer = null;
  }
  const until = Date.now() + mins * 60000;
  dnsServer.setPausedUntil(until);
  pauseResumeTimer = setTimeout(() => {
    resumeFromTimedPause(true).catch(() => {});
  }, mins * 60000 + 250);

  await broadcastState();
  return buildFullState();
}

async function resumeFromTimedPause(isAuto = false) {
  if (pauseResumeTimer) {
    clearTimeout(pauseResumeTimer);
    pauseResumeTimer = null;
  }
  dnsServer.setPausedUntil(null);
  if (!store.get('protectionEnabled')) {
    await handleToggleProtection(true);
    return buildFullState();
  }
  if (isAuto && tray && !tray.isDestroyed() && process.platform === 'win32') {
    try {
      tray.displayBalloon({
        title: 'NetShield DNS đã tự động bật lại',
        content: 'Hết thời gian tạm dừng. Hệ thống đã tiếp tục chặn quảng cáo.',
        iconType: 'info',
      });
    } catch {
      // ignore
    }
  }
  await broadcastState();
  return buildFullState();
}

async function startFocusMode(minutes) {
  const mins = Math.max(5, Math.min(480, Number(minutes) || 60));
  if (focusExpireTimer) {
    clearTimeout(focusExpireTimer);
    focusExpireTimer = null;
  }
  const until = Date.now() + mins * 60000;
  dnsServer.setFocusUntil(until);
  dnsServer.cache.clear();
  focusExpireTimer = setTimeout(() => {
    stopFocusMode(true).catch(() => {});
  }, mins * 60000 + 250);

  await broadcastState();
  return buildFullState();
}

async function stopFocusMode(isAuto = false) {
  if (focusExpireTimer) {
    clearTimeout(focusExpireTimer);
    focusExpireTimer = null;
  }
  dnsServer.setFocusUntil(null);
  dnsServer.cache.clear();
  if (isAuto && tray && !tray.isDestroyed() && process.platform === 'win32') {
    try {
      tray.displayBalloon({
        title: 'Đã hoàn thành phiên Tập trung!',
        content: 'NetShield đã mở lại mạng xã hội và các dịch vụ giải trí.',
        iconType: 'info',
      });
    } catch {
      // ignore
    }
  }
  await broadcastState();
  return buildFullState();
}

async function handleToggleProtection(enabled) {
  if (pauseResumeTimer) {
    clearTimeout(pauseResumeTimer);
    pauseResumeTimer = null;
  }
  dnsServer.setPausedUntil(null);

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

  if (mainWindow && !mainWindow.isDestroyed()) {
    try {
      mainWindow.hide();
    } catch {
      // ignore
    }
  }

  if (queryFlushTimer) clearInterval(queryFlushTimer);
  if (statsPushTimer) clearInterval(statsPushTimer);
  if (trayRefreshTimer) clearInterval(trayRefreshTimer);
  if (autoUpdateTimer) clearInterval(autoUpdateTimer);
  if (appUpdateCheckTimer) clearInterval(appUpdateCheckTimer);
  if (pauseResumeTimer) clearTimeout(pauseResumeTimer);
  if (focusExpireTimer) clearTimeout(focusExpireTimer);
  if (dailyDigestTimer) clearInterval(dailyDigestTimer);
  if (ipWatchTimer) clearInterval(ipWatchTimer);

  try {
    if (telegramBot) telegramBot.stop();
  } catch {
    // ignore
  }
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
  ipcMain.handle('dns:pauseFor', async (_e, minutes) => pauseProtectionFor(minutes));
  ipcMain.handle('dns:resumePause', async () => resumeFromTimedPause(false));
  ipcMain.handle('dns:startFocus', async (_e, minutes) => startFocusMode(minutes));
  ipcMain.handle('dns:stopFocus', async () => stopFocusMode(false));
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

  ipcMain.handle('device:remove', async (_e, ip) => {
    const cleanIp = String(ip || '').trim();
    if (!cleanIp || cleanIp === '127.0.0.1' || cleanIp === '::1') {
      throw new Error('Không thể xóa máy tính chủ hiện tại khỏi danh sách.');
    }
    dnsServer.removeDevice(cleanIp);

    const aliases = { ...(store.get('deviceAliases') || {}) };
    delete aliases[cleanIp];
    const rules = { ...(store.get('deviceRules') || {}) };
    delete rules[cleanIp];
    const bypassed = (store.get('bypassedDevices') || []).filter((x) => x !== cleanIp);

    store.update({
      deviceAliases: aliases,
      deviceRules: rules,
      bypassedDevices: bypassed,
    });
    dnsServer.cache.clear();
    await broadcastState();
    return { ok: true };
  });

  ipcMain.handle('device:updateRule', async (_e, ip, rule) => {
    const cleanIp = String(ip || '').trim();
    if (!cleanIp) throw new Error('Địa chỉ IP thiết bị không hợp lệ.');
    const rules = { ...(store.get('deviceRules') || {}) };
    if (!rule) {
      delete rules[cleanIp];
    } else {
      const blockedServices = Array.isArray(rule.blockedServices)
        ? rule.blockedServices.filter((s) => typeof s === 'string')
        : [];
      const safeSearch = Boolean(rule.safeSearch);
      const schedule = rule.schedule && typeof rule.schedule === 'object'
        ? {
            enabled: Boolean(rule.schedule.enabled),
            start: String(rule.schedule.start || '22:00'),
            end: String(rule.schedule.end || '06:00'),
            days: Array.isArray(rule.schedule.days) ? rule.schedule.days.map(Number) : [0, 1, 2, 3, 4, 5, 6],
            mode: rule.schedule.mode === 'block_all' ? 'block_all' : 'services',
          }
        : { enabled: false, start: '22:00', end: '06:00', days: [0, 1, 2, 3, 4, 5, 6], mode: 'services' };

      if (blockedServices.length === 0 && !safeSearch && !schedule.enabled) {
        delete rules[cleanIp];
      } else {
        rules[cleanIp] = { blockedServices, safeSearch, schedule };
      }
    }
    store.update({ deviceRules: rules });
    dnsServer.cache.clear();
    await broadcastState();
    return { ok: true };
  });

  ipcMain.handle('services:toggle', async (_e, serviceId, enabled) => {
    const set = new Set(store.get('globalBlockedServices') || []);
    if (enabled) set.add(serviceId);
    else set.delete(serviceId);
    store.update({ globalBlockedServices: Array.from(set) });
    dnsServer.cache.clear();
    await broadcastState();
    return { ok: true };
  });

  ipcMain.handle('services:setSafeSearch', async (_e, enabled) => {
    store.update({ safeSearchEnabled: Boolean(enabled) });
    dnsServer.cache.clear();
    await broadcastState();
    return { ok: true };
  });

  ipcMain.handle('security:clearAlerts', async () => {
    securityAlerts = [];
    await broadcastState();
    return { ok: true };
  });

  ipcMain.handle('network:dismissIpAlert', async () => {
    ipChangeAlert = null;
    await broadcastState();
    return { ok: true };
  });

  ipcMain.handle('system:setAutoStart', async (_e, enabled) => {
    if (enabled) {
      if (!winNet.isAdministrator()) {
        throw new Error('Cần quyền Quản trị (Administrator) để đăng ký tác vụ tự khởi động không hỏi UAC.');
      }
      await winStartup.enableAutoStart({
        exePath: process.execPath,
        appPath: app.getAppPath(),
        isPackaged: app.isPackaged,
      });
      autoStartEnabled = true;
      store.update({ autoStartWithWindows: true });
    } else {
      await winStartup.disableAutoStart();
      autoStartEnabled = false;
      store.update({ autoStartWithWindows: false });
    }
    await broadcastState();
    return { ok: true, enabled: autoStartEnabled };
  });

  ipcMain.handle('config:export', async () => {
    const dateTag = new Date().toISOString().slice(0, 10);
    const { canceled, filePath } = await dialog.showSaveDialog(mainWindow, {
      title: 'Xuất sao lưu cấu hình NetShield DNS',
      defaultPath: `netshield-backup-${dateTag}.json`,
      filters: [{ name: 'JSON Backup', extensions: ['json'] }],
    });
    if (canceled || !filePath) return { ok: false, canceled: true };
    const payload = store.exportBackup();
    fs.writeFileSync(filePath, JSON.stringify(payload, null, 2), 'utf8');
    return { ok: true, filePath };
  });

  ipcMain.handle('config:import', async () => {
    const { canceled, filePaths } = await dialog.showOpenDialog(mainWindow, {
      title: 'Nhập sao lưu cấu hình NetShield DNS',
      properties: ['openFile'],
      filters: [{ name: 'JSON Backup', extensions: ['json'] }],
    });
    if (canceled || !filePaths || !filePaths[0]) return { ok: false, canceled: true };
    const raw = fs.readFileSync(filePaths[0], 'utf8');
    const parsed = JSON.parse(raw);
    const updatedCfg = store.importBackup(parsed);
    await filterEngine.loadAllAsync();
    dnsServer.cache.clear();
    applyWindowTheme(updatedCfg.theme);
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
    await filterEngine.loadAllAsync();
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
    await filterEngine.loadAllAsync();
    dnsServer.cache.clear();
    await broadcastState();
    return { ok: true };
  });

  // Local Custom DNS Rewrites
  ipcMain.handle('rewrites:add', async (_e, rawDomain, rawIp) => {
    const domain = normalizeDomain(rawDomain);
    if (!domain) throw new Error('Tên miền nội bộ không hợp lệ (vd: router.home, nas.local).');
    const ip = String(rawIp || '').trim();
    if (!net.isIP(ip)) throw new Error('Địa chỉ IP đích không hợp lệ (vd: 192.168.1.1).');

    const list = (store.get('dnsRewrites') || []).filter((r) => r.domain !== domain);
    const entry = { id: `rw-${Date.now()}`, domain, ip, enabled: true };
    list.push(entry);
    store.update({ dnsRewrites: list });
    dnsServer.cache.clear();
    await broadcastState();
    return { ok: true, entry };
  });

  ipcMain.handle('rewrites:toggle', async (_e, id, enabled) => {
    const list = (store.get('dnsRewrites') || []).map((r) =>
      r.id === id ? { ...r, enabled: Boolean(enabled) } : r
    );
    store.update({ dnsRewrites: list });
    dnsServer.cache.clear();
    await broadcastState();
    return { ok: true };
  });

  ipcMain.handle('rewrites:remove', async (_e, id) => {
    const list = (store.get('dnsRewrites') || []).filter((r) => r.id !== id);
    store.update({ dnsRewrites: list });
    dnsServer.cache.clear();
    await broadcastState();
    return { ok: true };
  });

  // Network Health Check & Upstream Speed Benchmark
  ipcMain.handle('diagnostics:run', async () => {
    networkInfo = await winNet.getNetworkInfo();
    return runFullDiagnostics({ dnsServer, networkInfo, systemDnsApplied });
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
  ipcMain.handle('update:openFolder', () => {
    const p = updater && updater.state && updater.state.downloadedPath;
    if (p && fs.existsSync(p)) {
      shell.showItemInFolder(p);
      return { ok: true };
    }
    return { ok: false, error: 'Chưa có tệp cài đặt đã tải về.' };
  });
  ipcMain.handle('update:install', async () => {
    // Await real confirmation that Windows started the installer BEFORE releasing lock & quitting!
    const res = await updater.launchInstaller({
      openPath: (filePath) => shell.openPath(filePath),
    });
    if (res && res.ok) {
      app.releaseSingleInstanceLock();
      setTimeout(() => quitAndCleanup(), 250);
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

  // Telegram Remote Control IPC
  ipcMain.handle('telegram:saveConfig', async (_e, patch) => {
    const cur = store.get('telegram') || {};
    const next = {
      ...cur,
      ...(patch || {}),
    };
    if (typeof next.botToken === 'string') next.botToken = next.botToken.trim();
    store.update({ telegram: next });

    if (next.enabled && next.botToken) {
      await telegramBot.start();
    } else {
      telegramBot.stop();
    }
    await broadcastState();
    return telegramBot.getState();
  });

  ipcMain.handle('telegram:testToken', async (_e, token) => {
    const clean = String(token || '').trim() || (store.get('telegram') && store.get('telegram').botToken) || '';
    const info = await telegramBot.testConnection(clean);
    return { ok: true, botInfo: info };
  });

  ipcMain.handle('telegram:generatePairCode', async () => {
    const code = telegramBot.generatePairingCode();
    await broadcastState();
    return code;
  });

  ipcMain.handle('telegram:addUser', async (_e, chatId, name) => {
    const st = telegramBot.addAllowedUser({ chatId, name });
    await broadcastState();
    return st;
  });

  ipcMain.handle('telegram:removeUser', async (_e, chatId) => {
    const st = telegramBot.removeAllowedUser(chatId);
    await broadcastState();
    return st;
  });

  ipcMain.handle('telegram:sendTest', async () => telegramBot.sendTestNotification());
  ipcMain.handle('telegram:sendDigestNow', async () => telegramBot.sendDailyDigest(await buildFullState()));
}

async function bootstrap() {
  ensureIcons();

  const dataDir = path.join(app.getPath('userData'), 'netshield-data');
  store = new ConfigStore(dataDir);
  filterEngine = new FilterEngine(store);
  await filterEngine.loadAllAsync();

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

  vendorLookup = new VendorLookup();
  vendorLookup.refresh().catch(() => {});

  dnsServer = new DnsServer({
    store,
    filterEngine,
    getLocalLanIps: () => (networkInfo && networkInfo.lanIps) || winNet.getFastLocalLanIps(),
    vendorLookup,
  });

  dnsServer.on('pause-expired', () => {
    resumeFromTimedPause(true).catch(() => {});
  });

  dnsServer.on('focus-expired', () => {
    stopFocusMode(true).catch(() => {});
  });

  dnsServer.on('phishing-alert', (alert) => {
    const key = `${alert.clientIp}:${alert.domain}`;
    const now = Date.now();
    const last = phishingAlertCooldown.get(key) || 0;
    if (now - last < 60000) return;
    phishingAlertCooldown.set(key, now);

    const aliases = store.get('deviceAliases') || {};
    const vendorInfo = !alert.isLocal && vendorLookup ? vendorLookup.getByIp(alert.clientIp) : null;
    const deviceName = alert.isLocal
      ? 'Máy tính này (PC)'
      : aliases[alert.clientIp] || (vendorInfo && vendorInfo.vendor ? `${vendorInfo.vendor} (${alert.clientIp})` : alert.clientIp);

    const enriched = { ...alert, deviceName };
    securityAlerts.unshift(enriched);
    if (securityAlerts.length > 20) securityAlerts.length = 20;

    if (store.get('phishingAlertsEnabled') !== false) {
      if (tray && !tray.isDestroyed() && process.platform === 'win32') {
        try {
          tray.displayBalloon({
            title: '⚠️ NetShield đã chặn trang web lừa đảo!',
            content: `${deviceName} vừa cố truy cập "${alert.domain}". Đã tự động chặn an toàn.`,
            iconType: 'warning',
          });
        } catch {
          // ignore
        }
      }
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.webContents.send('security:alert', enriched);
      }
    }
    if (telegramBot) {
      telegramBot.notifyPhishingAlert(enriched).catch(() => {});
    }
  });

  dnsServer.on('new-device', (device) => {
    if (telegramBot) {
      telegramBot.notifyNewDevice(device).catch(() => {});
    }
  });

  telegramBot = new TelegramController({
    store,
    actions: {
      getSnapshot: () => buildFullState(),
      setProtection: (enabled) => handleToggleProtection(enabled),
      pauseFor: (mins) => pauseProtectionFor(mins),
      resumePause: () => resumeFromTimedPause(false),
      startFocus: (mins) => startFocusMode(mins),
      stopFocus: () => stopFocusMode(false),
      setWifiShare: (enabled) => handleToggleWifiShare(enabled),
      toggleService: async (serviceId, enabled) => {
        const set = new Set(store.get('globalBlockedServices') || []);
        if (enabled) set.add(serviceId);
        else set.delete(serviceId);
        store.update({ globalBlockedServices: Array.from(set) });
        dnsServer.cache.clear();
        await broadcastState();
      },
      setSafeSearch: async (enabled) => {
        store.update({ safeSearchEnabled: Boolean(enabled) });
        dnsServer.cache.clear();
        await broadcastState();
      },
      setDeviceBypass: async (ip, bypassed) => {
        const set = new Set(store.get('bypassedDevices') || []);
        if (bypassed) set.add(ip);
        else set.delete(ip);
        store.update({ bypassedDevices: Array.from(set) });
        await broadcastState();
      },
      updateDeviceRule: async (ip, rule) => {
        const rules = { ...(store.get('deviceRules') || {}) };
        if (!rule) delete rules[ip];
        else rules[ip] = rule;
        store.update({ deviceRules: rules });
        dnsServer.cache.clear();
        await broadcastState();
      },
      addBlacklist: async (domain) => {
        const d = filterEngine.addBlacklist(domain);
        dnsServer.cache.clear();
        await broadcastState();
        return d;
      },
      removeBlacklist: async (domain) => {
        filterEngine.removeBlacklist(domain);
        dnsServer.cache.clear();
        await broadcastState();
      },
      addWhitelist: async (domain) => {
        const d = filterEngine.addWhitelist(domain);
        dnsServer.cache.clear();
        await broadcastState();
        return d;
      },
      removeWhitelist: async (domain) => {
        filterEngine.removeWhitelist(domain);
        dnsServer.cache.clear();
        await broadcastState();
      },
      testDomain: (domain) => filterEngine.check(domain),
      getLogs: (statusMode) => dnsServer.getQueryLog({ status: statusMode || 'all', limit: 15 }),
      updateBlocklists: async () => {
        const res = await filterEngine.updateAllEnabledSources();
        dnsServer.cache.clear();
        await broadcastState();
        return res;
      },
      flushCache: async () => {
        await winNet.flushWindowsDns();
        dnsServer.cache.clear();
        await broadcastState();
      },
    },
  });

  telegramBot.on('state', (tgState) => {
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send('telegram:state', tgState);
    }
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
  const [startRes, fullNetInfo, detectedAutoStart] = await Promise.all([
    startOrRestartDnsServer(),
    winNet.getNetworkInfo(),
    winStartup.isAutoStartEnabled(),
  ]);
  networkInfo = fullNetInfo;
  autoStartEnabled = Boolean(detectedAutoStart);
  const cfg = store.getAll();

  // Check if PC LAN IP changed since last session when Wi-Fi sharing is active
  const currentPrimaryIp = networkInfo && networkInfo.primaryIp;
  const savedIp = cfg.lastKnownLanIp;
  if (currentPrimaryIp && currentPrimaryIp !== '127.0.0.1') {
    if (cfg.wifiShareEnabled && savedIp && savedIp !== '127.0.0.1' && savedIp !== currentPrimaryIp) {
      ipChangeAlert = { oldIp: savedIp, newIp: currentPrimaryIp, detectedAt: Date.now() };
      if (telegramBot) telegramBot.notifyIpChanged({ oldIp: savedIp, newIp: currentPrimaryIp }).catch(() => {});
    }
    store.update({ lastKnownLanIp: currentPrimaryIp });
  }

  // Start Telegram Bot automatically if configured & enabled
  if (cfg.telegram && cfg.telegram.enabled && cfg.telegram.botToken) {
    telegramBot.start().catch(() => {});
  }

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

  // Lightweight Delta IPC: push only compact stats tick while window is visible (0% UI overhead in tray!)
  statsPushTimer = setInterval(() => {
    if (!mainWindow || mainWindow.isDestroyed() || !mainWindow.isVisible()) return;
    try {
      const timedPaused = Boolean(dnsServer && dnsServer.isTimedPaused());
      const focusActive = Boolean(dnsServer && dnsServer.isFocusActive());
      mainWindow.webContents.send('app:statsTick', {
        dashboard: dnsServer.getDashboardData(),
        pausedUntil: timedPaused ? dnsServer.pausedUntil : null,
        focusUntil: focusActive ? dnsServer.focusUntil : null,
      });
    } catch {
      // ignore
    }
  }, 2000);

  // Refresh tray tooltip gently every 10s
  trayRefreshTimer = setInterval(() => {
    updateTray();
  }, 10000);

  // Check Telegram Daily Digest schedule every 60s
  dailyDigestTimer = setInterval(async () => {
    const tg = store.get('telegram') || {};
    if (!tg.enabled || !tg.dailyDigestEnabled || !tg.botToken) return;
    const now = new Date();
    const todayKey = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;
    if (tg.lastDigestDate === todayKey) return;
    const [hStr, mStr] = String(tg.dailyDigestTime || '21:00').split(':');
    const targetMin = (parseInt(hStr, 10) || 21) * 60 + (parseInt(mStr, 10) || 0);
    const curMin = now.getHours() * 60 + now.getMinutes();
    if (curMin >= targetMin) {
      store.update({ telegram: { ...tg, lastDigestDate: todayKey } });
      await telegramBot.sendDailyDigest(await buildFullState()).catch(() => {});
    }
  }, 60000);

  // Watch for LAN IP changes & refresh ARP vendor table periodically
  ipWatchTimer = setInterval(async () => {
    vendorLookup.refresh().catch(() => {});
    const latestIps = winNet.getFastLocalLanIps();
    const newIp = latestIps[0];
    const prevIp = store.get('lastKnownLanIp');
    if (newIp && newIp !== '127.0.0.1' && prevIp && prevIp !== '127.0.0.1' && newIp !== prevIp) {
      store.update({ lastKnownLanIp: newIp });
      networkInfo = await winNet.getNetworkInfo();
      if (store.get('wifiShareEnabled')) {
        ipChangeAlert = { oldIp: prevIp, newIp, detectedAt: Date.now() };
        if (telegramBot) telegramBot.notifyIpChanged({ oldIp: prevIp, newIp }).catch(() => {});
        if (tray && !tray.isDestroyed() && process.platform === 'win32') {
          try {
            tray.displayBalloon({
              title: 'Địa chỉ IP Wi-Fi của máy tính đã thay đổi',
              content: `IP đổi từ ${prevIp} sang ${newIp}. Hãy cập nhật DNS trên điện thoại hoặc cố định IP trên router.`,
              iconType: 'info',
            });
          } catch {
            // ignore
          }
        }
      }
      await broadcastState();
    }
  }, 30000);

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
