'use strict';

const crypto = require('crypto');
const { EventEmitter } = require('events');

const TELEGRAM_API_BASE = 'https://api.telegram.org';

function escapeMdHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function fmtNum(n) {
  return Number(n || 0).toLocaleString('vi-VN');
}

function fmtCountdown(ms) {
  const secTotal = Math.max(0, Math.ceil(ms / 1000));
  const m = Math.floor(secTotal / 60);
  const s = secTotal % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

class TelegramController extends EventEmitter {
  /**
   * @param {object} opts
   * @param {object} opts.store - ConfigStore
   * @param {object} opts.actions - Bridge callbacks to control NetShield (getSnapshot, setProtection, pauseFor, resumePause, setWifiShare, toggleService, setSafeSearch, setDeviceBypass, updateDeviceRule, addBlacklist, removeBlacklist, addWhitelist, removeWhitelist, testDomain, getLogs, updateBlocklists, flushCache)
   * @param {string} [opts.apiBase] - Override API URL for tests
   */
  constructor({ store, actions, apiBase = TELEGRAM_API_BASE }) {
    super();
    this.store = store;
    this.actions = actions;
    this.apiBase = apiBase.replace(/\/+$/, '');

    this.running = false;
    this.connected = false;
    this.botInfo = null; // { id, username, first_name }
    this.lastError = null;
    this.offset = 0;
    this._pollAbort = null;
    this._pollTimer = null;

    this.pairingCode = null; // { code: '123456', expiresAt: number }
    this.activityLog = []; // latest 60 events
    this.maxLog = 60;
  }

  _getConfig() {
    const t = this.store.get('telegram') || {};
    return {
      enabled: Boolean(t.enabled),
      botToken: String(t.botToken || '').trim(),
      allowedUsers: Array.isArray(t.allowedUsers) ? t.allowedUsers : [],
      notifyPhishing: t.notifyPhishing !== false,
      notifyIpChange: t.notifyIpChange !== false,
      notifyNewDevice: Boolean(t.notifyNewDevice),
      dailyDigestEnabled: Boolean(t.dailyDigestEnabled),
      dailyDigestTime: String(t.dailyDigestTime || '21:00'),
      lastDigestDate: t.lastDigestDate || null,
    };
  }

  _saveConfig(patch) {
    const current = this._getConfig();
    const next = { ...current, ...patch };
    this.store.update({ telegram: next });
    return next;
  }

  _logActivity({ type = 'info', from = 'Hệ thống', chatId = null, command = '', result = '', ok = true }) {
    const entry = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: Date.now(),
      type,
      from,
      chatId,
      command,
      result,
      ok,
    };
    this.activityLog.unshift(entry);
    if (this.activityLog.length > this.maxLog) {
      this.activityLog.length = this.maxLog;
    }
    this.emit('state', this.getState());
  }

  getState() {
    const cfg = this._getConfig();
    const pairingValid = this.pairingCode && this.pairingCode.expiresAt > Date.now()
      ? { ...this.pairingCode }
      : null;
    if (!pairingValid) this.pairingCode = null;

    return {
      enabled: cfg.enabled,
      hasToken: Boolean(cfg.botToken),
      running: this.running,
      connected: this.connected,
      botInfo: this.botInfo ? { ...this.botInfo } : null,
      lastError: this.lastError,
      allowedUsers: cfg.allowedUsers,
      notifyPhishing: cfg.notifyPhishing,
      notifyIpChange: cfg.notifyIpChange,
      notifyNewDevice: cfg.notifyNewDevice,
      dailyDigestEnabled: cfg.dailyDigestEnabled,
      dailyDigestTime: cfg.dailyDigestTime,
      pairingCode: pairingValid,
      activityLog: this.activityLog.slice(0, 40),
    };
  }

  generatePairingCode() {
    const num = crypto.randomInt(100000, 1000000);
    this.pairingCode = {
      code: String(num),
      expiresAt: Date.now() + 5 * 60 * 1000, // 5 minutes
    };
    this._logActivity({
      type: 'pair',
      from: 'Desktop App',
      command: 'Tạo mã ghép nối',
      result: `Mã ${this.pairingCode.code} (hết hạn sau 5 phút)`,
    });
    return this.pairingCode;
  }

  addAllowedUser({ chatId, name, username }) {
    const cleanId = String(chatId || '').trim();
    if (!/^-?\d+$/.test(cleanId)) {
      throw new Error('Chat ID phải là một dãy số hợp lệ.');
    }
    const cfg = this._getConfig();
    const exists = cfg.allowedUsers.find((u) => String(u.chatId) === cleanId);
    if (exists) {
      exists.name = name || exists.name || `Chat ${cleanId}`;
      exists.username = username || exists.username || '';
      this._saveConfig({ allowedUsers: cfg.allowedUsers });
    } else {
      const next = [
        ...cfg.allowedUsers,
        {
          chatId: cleanId,
          name: name || `Người dùng (${cleanId})`,
          username: username || '',
          addedAt: new Date().toISOString(),
        },
      ];
      this._saveConfig({ allowedUsers: next });
    }
    this.emit('state', this.getState());
    return this.getState();
  }

  removeAllowedUser(chatId) {
    const cleanId = String(chatId || '').trim();
    const cfg = this._getConfig();
    const next = cfg.allowedUsers.filter((u) => String(u.chatId) !== cleanId);
    this._saveConfig({ allowedUsers: next });
    this._logActivity({
      type: 'auth',
      from: 'Desktop App',
      chatId: cleanId,
      command: 'Gỡ quyền điều khiển',
      result: `Đã xóa Chat ID ${cleanId}`,
    });
    return this.getState();
  }

  isAuthorized(chatId) {
    const cleanId = String(chatId || '');
    const cfg = this._getConfig();
    return cfg.allowedUsers.some((u) => String(u.chatId) === cleanId);
  }

  async _callApi(method, payload = null, { tokenOverride = null, timeoutMs = 15000, signal = null } = {}) {
    const token = tokenOverride || this._getConfig().botToken;
    if (!token) throw new Error('Chưa nhập Telegram Bot Token.');

    const url = `${this.apiBase}/bot${token}/${method}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    if (signal) {
      if (signal.aborted) controller.abort();
      else signal.addEventListener('abort', () => controller.abort(), { once: true });
    }

    try {
      const opts = {
        method: payload ? 'POST' : 'GET',
        signal: controller.signal,
        headers: payload ? { 'Content-Type': 'application/json' } : {},
        body: payload ? JSON.stringify(payload) : undefined,
      };
      const res = await fetch(url, opts);
      const data = await res.json().catch(() => null);
      if (!res.ok || !data || !data.ok) {
        const desc = (data && data.description) || `HTTP ${res.status}`;
        throw new Error(desc);
      }
      return data.result;
    } finally {
      clearTimeout(timer);
    }
  }

  async testConnection(tokenOverride = null) {
    const me = await this._callApi('getMe', null, { tokenOverride, timeoutMs: 10000 });
    this.botInfo = {
      id: me.id,
      username: me.username || '',
      first_name: me.first_name || 'NetShield Bot',
    };
    this.lastError = null;
    this.emit('state', this.getState());
    return this.botInfo;
  }

  async _registerCommands() {
    try {
      await this._callApi('setMyCommands', {
        commands: [
          { command: 'menu', description: 'Mở bảng điều khiển nút bấm' },
          { command: 'status', description: 'Xem trạng thái DNS & Wi-Fi' },
          { command: 'on', description: 'Bật chặn quảng cáo DNS' },
          { command: 'off', description: 'Tắt chặn quảng cáo DNS' },
          { command: 'pause', description: 'Tạm dừng lọc (5 / 15 / 30 phút)' },
          { command: 'resume', description: 'Tiếp tục bảo vệ ngay' },
          { command: 'focus', description: 'Chế độ Tập trung (30 / 60 / 120 phút hoặc off)' },
          { command: 'wifi', description: 'Bật/tắt chia sẻ bộ lọc qua Wi-Fi' },
          { command: 'services', description: 'Bật/tắt chặn dịch vụ (TikTok, 18+, TV...)' },
          { command: 'devices', description: 'Quản lý danh sách thiết bị' },
          { command: 'block', description: 'Chặn tên miền (/block domain)' },
          { command: 'allow', description: 'Cho phép tên miền (/allow domain)' },
          { command: 'test', description: 'Kiểm tra tên miền (/test domain)' },
          { command: 'logs', description: 'Xem nhật ký truy vấn gần nhất' },
          { command: 'stats', description: 'Xem thống kê & Top quảng cáo bị chặn' },
          { command: 'report', description: 'Báo cáo tổng kết 7 ngày & dữ liệu tiết kiệm' },
          { command: 'update', description: 'Cập nhật toàn bộ danh sách chặn' },
          { command: 'flush', description: 'Xóa bộ nhớ đệm DNS' },
          { command: 'help', description: 'Hướng dẫn tất cả câu lệnh' },
        ],
      });
    } catch {
      // Non-fatal
    }
  }

  async start() {
    this.stop();
    const cfg = this._getConfig();
    if (!cfg.enabled || !cfg.botToken) {
      this.connected = false;
      this.running = false;
      this.emit('state', this.getState());
      return this.getState();
    }

    this.running = true;
    this.lastError = null;
    this.emit('state', this.getState());

    try {
      await this.testConnection();
      this.connected = true;
      await this._registerCommands();
      this._logActivity({
        type: 'system',
        from: 'Bot',
        command: 'Kết nối Telegram',
        result: `Đã sẵn sàng (@${this.botInfo.username})`,
      });
      this._schedulePoll(100);
    } catch (err) {
      this.connected = false;
      this.running = false;
      this.lastError = err.message || 'Không thể kết nối Telegram Bot.';
      this._logActivity({
        type: 'error',
        from: 'Bot',
        command: 'Kết nối Telegram',
        result: this.lastError,
        ok: false,
      });
      throw err;
    }

    return this.getState();
  }

  stop() {
    this.running = false;
    this.connected = false;
    if (this._pollTimer) {
      clearTimeout(this._pollTimer);
      this._pollTimer = null;
    }
    if (this._pollAbort) {
      try {
        this._pollAbort.abort();
      } catch {
        // ignore
      }
      this._pollAbort = null;
    }
    this.emit('state', this.getState());
  }

  _schedulePoll(delayMs = 500) {
    if (!this.running) return;
    if (this._pollTimer) clearTimeout(this._pollTimer);
    this._pollTimer = setTimeout(() => {
      this._pollOnce();
    }, delayMs);
  }

  async _pollOnce() {
    if (!this.running) return;
    const abort = new AbortController();
    this._pollAbort = abort;

    try {
      const updates = await this._callApi(
        'getUpdates',
        {
          offset: this.offset,
          timeout: 22,
          allowed_updates: ['message', 'callback_query'],
        },
        { timeoutMs: 30000, signal: abort.signal }
      );

      if (!this.running) return;
      this.connected = true;
      this.lastError = null;

      if (Array.isArray(updates) && updates.length > 0) {
        for (const upd of updates) {
          if (typeof upd.update_id === 'number' && upd.update_id >= this.offset) {
            this.offset = upd.update_id + 1;
          }
          await this.handleUpdate(upd);
        }
      }
      this._schedulePoll(250);
    } catch (err) {
      if (!this.running) return;
      if (err.name === 'AbortError') return;
      this.connected = false;
      this.lastError = err.message || 'Mất kết nối tạm thời với Telegram.';
      this.emit('state', this.getState());
      // Exponential-like gentle retry every 5s
      this._schedulePoll(5000);
    }
  }

  async sendMessage(chatId, htmlText, replyMarkup = null) {
    const body = {
      chat_id: chatId,
      text: htmlText,
      parse_mode: 'HTML',
      disable_web_page_preview: true,
    };
    if (replyMarkup) body.reply_markup = replyMarkup;
    return this._callApi('sendMessage', body);
  }

  async editMessage(chatId, messageId, htmlText, replyMarkup = null) {
    const body = {
      chat_id: chatId,
      message_id: messageId,
      text: htmlText,
      parse_mode: 'HTML',
      disable_web_page_preview: true,
    };
    if (replyMarkup) body.reply_markup = replyMarkup;
    try {
      return await this._callApi('editMessageText', body);
    } catch (err) {
      // Ignore Telegram "message is not modified" benign error
      if (String(err.message || '').toLowerCase().includes('not modified')) return null;
      throw err;
    }
  }

  async answerCallback(callbackQueryId, text = '') {
    try {
      await this._callApi('answerCallbackQuery', {
        callback_query_id: callbackQueryId,
        text: text.slice(0, 180),
      });
    } catch {
      // ignore
    }
  }

  async broadcastToAllowed(htmlText, replyMarkup = null) {
    const cfg = this._getConfig();
    if (!cfg.enabled || !cfg.botToken || cfg.allowedUsers.length === 0) return { sent: 0 };
    let sent = 0;
    for (const user of cfg.allowedUsers) {
      try {
        await this.sendMessage(user.chatId, htmlText, replyMarkup);
        sent++;
      } catch {
        // ignore individual send errors
      }
    }
    return { sent };
  }

  async sendTestNotification() {
    const cfg = this._getConfig();
    if (cfg.allowedUsers.length === 0) {
      throw new Error('Chưa có tài khoản Telegram nào được ghép nối. Hãy tạo mã ghép nối hoặc thêm Chat ID trước.');
    }
    const snap = await this.actions.getSnapshot();
    const { text, markup } = this._buildMainMenuView(snap);
    const res = await this.broadcastToAllowed(`✅ <b>Kiểm tra kết nối từ NetShield DNS</b>\n\n${text}`, markup);
    this._logActivity({
      type: 'notify',
      from: 'Desktop App',
      command: 'Gửi tin nhắn thử',
      result: `Đã gửi tới ${res.sent} tài khoản`,
    });
    return res;
  }

  async notifyPhishingAlert(alert) {
    const cfg = this._getConfig();
    if (!cfg.enabled || !cfg.notifyPhishing) return;
    const msg =
      `⚠️ <b>CẢNH BÁO LỪA ĐẢO / MÃ ĐỘC</b>\n` +
      `• Thiết bị: <b>${escapeMdHtml(alert.deviceName)}</b> (<code>${escapeMdHtml(alert.clientIp)}</code>)\n` +
      `• Tên miền bị chặn: <code>${escapeMdHtml(alert.domain)}</code>\n` +
      `• Trạng thái: <b>Đã tự động chặn an toàn</b>`;
    await this.broadcastToAllowed(msg);
  }

  async notifyIpChanged({ oldIp, newIp }) {
    const cfg = this._getConfig();
    if (!cfg.enabled || !cfg.notifyIpChange) return;
    const msg =
      `📶 <b>Địa chỉ IP Wi-Fi của máy tính vừa thay đổi</b>\n` +
      `• IP cũ: <code>${escapeMdHtml(oldIp)}</code>\n` +
      `• IP mới: <code>${escapeMdHtml(newIp)}</code>\n` +
      `Hãy cập nhật lại địa chỉ DNS trên điện thoại sang <code>${escapeMdHtml(newIp)}</code> (hoặc cố định IP trên router).`;
    await this.broadcastToAllowed(msg);
  }

  async notifyNewDevice(device) {
    const cfg = this._getConfig();
    if (!cfg.enabled || !cfg.notifyNewDevice) return;
    const msg =
      `📱 <b>Phát hiện thiết bị mới kết nối bộ lọc Wi-Fi</b>\n` +
      `• Thiết bị: <b>${escapeMdHtml(device.name)}</b>\n` +
      `• IP: <code>${escapeMdHtml(device.ip)}</code>` +
      (device.vendor ? `\n• Hãng: ${escapeMdHtml(device.vendor)}` : '');
    const markup = {
      inline_keyboard: [
        [{ text: '⚙️ Quản lý thiết bị này', callback_data: `dev:${device.ip}` }],
      ],
    };
    await this.broadcastToAllowed(msg, markup);
  }

  _fmtSavedBytes(bytes) {
    const b = Number(bytes || 0);
    if (b >= 1024 * 1024 * 1024) return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
    if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MB`;
    if (b >= 1024) return `${(b / 1024).toFixed(0)} KB`;
    return `${b} B`;
  }

  _buildReportView(snap) {
    const dash = snap.dashboard;
    const days = dash.daily7 || [];
    const total7 = days.reduce((s, d) => s + (d.total || 0), 0);
    const blocked7 = days.reduce((s, d) => s + (d.blocked || 0), 0);
    const saved7 = days.reduce((s, d) => s + (d.savedBytes || 0), 0);
    const rate7 = total7 > 0 ? ((blocked7 / total7) * 100).toFixed(1) : '0.0';
    const today = days[days.length - 1] || { total: 0, blocked: 0, savedBytes: 0 };

    const dayLines = days.map((d) => {
      const r = d.total > 0 ? Math.round((d.blocked / d.total) * 100) : 0;
      return `• <code>${d.label}</code>: <b>${fmtNum(d.blocked)}</b> chặn / ${fmtNum(d.total)} (${r}%)`;
    });

    const text =
      `📈 <b>Báo cáo NetShield DNS (7 ngày gần nhất)</b>\n\n` +
      `• Hôm nay: <b>${fmtNum(today.blocked)}</b> quảng cáo bị chặn (~<b>${this._fmtSavedBytes(today.savedBytes)}</b> tiết kiệm)\n` +
      `• Tổng 7 ngày: <b>${fmtNum(blocked7)}</b> / ${fmtNum(total7)} truy vấn (<b>${rate7}%</b>)\n` +
      `• Băng thông ước tính tiết kiệm (7 ngày): <b>~${this._fmtSavedBytes(saved7)}</b>\n\n` +
      `<b>Chi tiết theo ngày:</b>\n${dayLines.join('\n')}`;

    return {
      text,
      markup: {
        inline_keyboard: [
          [
            { text: '📊 Thống kê phiên', callback_data: 'view:stats' },
            { text: '⬅️ Menu chính', callback_data: 'view:menu' },
          ],
        ],
      },
    };
  }

  async sendDailyDigest(snap) {
    const cfg = this._getConfig();
    if (!cfg.enabled || cfg.allowedUsers.length === 0) return { sent: 0 };
    const { text, markup } = this._buildReportView(snap);
    const res = await this.broadcastToAllowed(`🌙 <b>Báo cáo tổng kết cuối ngày</b>\n\n${text}`, markup);
    this._logActivity({
      type: 'notify',
      from: 'Hệ thống',
      command: 'Báo cáo cuối ngày',
      result: `Đã gửi tới ${res.sent} tài khoản`,
    });
    return res;
  }

  // ---- View Builders for Interactive Telegram Keyboards ----

  _buildMainMenuView(snap) {
    const cfg = snap.config;
    const dash = snap.dashboard;
    const running = Boolean(dash.status.running);
    const timedPaused = Boolean(snap.pausedUntil && snap.pausedUntil > Date.now());
    const focusActive = Boolean(snap.focusUntil && snap.focusUntil > Date.now());
    const protOn = Boolean(cfg.protectionEnabled) && running && !timedPaused;
    const wifiOn = Boolean(cfg.wifiShareEnabled) && running;
    const lanIp = (snap.network && snap.network.primaryIp) || '127.0.0.1';

    const total = dash.sessionStats.totalQueries || 0;
    const blocked = dash.sessionStats.blockedQueries || 0;
    const rate = total > 0 ? ((blocked / total) * 100).toFixed(1) : '0.0';
    const devicesCount = Math.max(1, (dash.devices || []).length);

    const statusLine = !running
      ? '🔴 Máy chủ DNS đang dừng'
      : timedPaused
        ? `⏸️ Tạm dừng (còn ${fmtCountdown(snap.pausedUntil - Date.now())})`
        : protOn
          ? '🟢 Đang bảo vệ hoạt động'
          : '⚪ Bộ lọc đang tắt';

    const text =
      `🛡️ <b>NetShield DNS — Điều khiển từ xa</b>\n\n` +
      `• Trạng thái: <b>${statusLine}</b>\n` +
      (focusActive ? `• Tập trung (Focus): <b>🎯 Đang bật (còn ${fmtCountdown(snap.focusUntil - Date.now())})</b>\n` : '') +
      `• Chia sẻ Wi-Fi: <b>${wifiOn ? `Đang bật (${lanIp})` : 'Đang tắt'}</b>\n` +
      `• Phiên hiện tại: <b>${fmtNum(blocked)}</b> / ${fmtNum(total)} truy vấn bị chặn (<b>${rate}%</b>)\n` +
      `• Thiết bị: <b>${devicesCount}</b> • Luật lọc: <b>${fmtNum(dash.filterSummary.totalBlockedRules)}</b>`;

    const protBtn = timedPaused
      ? { text: '▶️ Tiếp tục bảo vệ ngay', callback_data: 'act:resume' }
      : protOn
        ? { text: '🔴 Tắt DNS', callback_data: 'act:off' }
        : { text: '🟢 Bật DNS', callback_data: 'act:on' };

    const wifiBtn = wifiOn
      ? { text: '📶 Tắt Wi-Fi Share', callback_data: 'act:wifi_off' }
      : { text: '📶 Bật Wi-Fi Share', callback_data: 'act:wifi_on' };

    const focusRow = focusActive
      ? [{ text: `⏹️ Tắt chế độ Tập trung (còn ${fmtCountdown(snap.focusUntil - Date.now())})`, callback_data: 'act:focus_off' }]
      : [
          { text: '🎯 Tập trung 30p', callback_data: 'act:focus:30' },
          { text: '🎯 60p', callback_data: 'act:focus:60' },
          { text: '🎯 120p', callback_data: 'act:focus:120' },
        ];

    const markup = {
      inline_keyboard: [
        [protBtn, wifiBtn],
        [
          { text: '⏸️ Tạm dừng 5p', callback_data: 'act:pause:5' },
          { text: '⏸️ 15p', callback_data: 'act:pause:15' },
          { text: '⏸️ 30p', callback_data: 'act:pause:30' },
        ],
        focusRow,
        [
          { text: '🧩 Chặn dịch vụ', callback_data: 'view:services' },
          { text: '📱 Thiết bị', callback_data: 'view:devices' },
        ],
        [
          { text: '📊 Thống kê', callback_data: 'view:stats' },
          { text: '📈 Báo cáo 7 ngày', callback_data: 'view:report' },
        ],
        [
          { text: '📋 Nhật ký', callback_data: 'view:logs' },
          { text: '🔄 Cập nhật bộ lọc', callback_data: 'act:update_lists' },
        ],
        [
          { text: '🧹 Xóa Cache', callback_data: 'act:flush' },
          { text: '↻ Làm mới', callback_data: 'view:menu' },
        ],
      ],
    };

    return { text, markup };
  }

  _buildServicesView(snap) {
    const cfg = snap.config;
    const active = new Set(cfg.globalBlockedServices || []);
    const catalog = snap.serviceCatalog || [];
    const safeOn = Boolean(cfg.safeSearchEnabled);

    const text =
      `🧩 <b>Chặn nhanh theo dịch vụ (Toàn mạng)</b>\n` +
      `Nhấn vào nút bên dưới để Bật (🔴 Đang chặn) hoặc Tắt (⚪ Cho phép):\n\n` +
      `• SafeSearch (Google/Bing/YouTube): <b>${safeOn ? 'Đang bật' : 'Đang tắt'}</b>\n` +
      `• Số dịch vụ đang chặn: <b>${active.size}</b>`;

    const rows = [
      [{ text: `${safeOn ? '🟢' : '⚪'} SafeSearch (Google/Bing/YouTube)`, callback_data: `svc:safesearch:${safeOn ? '0' : '1'}` }],
    ];

    for (let i = 0; i < catalog.length; i += 2) {
      const pair = catalog.slice(i, i + 2).map((svc) => {
        const isBlocked = active.has(svc.id);
        return {
          text: `${isBlocked ? '🔴' : '⚪'} ${svc.name}`,
          callback_data: `svc:${svc.id}:${isBlocked ? '0' : '1'}`,
        };
      });
      rows.push(pair);
    }

    rows.push([{ text: '⬅️ Quay lại Menu chính', callback_data: 'view:menu' }]);
    return { text, markup: { inline_keyboard: rows } };
  }

  _buildDevicesListView(snap) {
    const devices = (snap.dashboard && snap.dashboard.devices) || [];
    const lines = devices.map((d, idx) => {
      const stateIcon = d.bypassed
        ? '🟡 Bỏ qua'
        : d.scheduleActive && d.rule && d.rule.schedule && d.rule.schedule.mode === 'block_all'
          ? '🔒 Đang khóa'
          : d.active
            ? '🟢 Bảo vệ'
            : '⚪ Chờ';
      return `${idx + 1}. <b>${escapeMdHtml(d.name)}</b> (<code>${escapeMdHtml(d.ip)}</code>)\n    ${stateIcon} • Chặn ${fmtNum(d.blockedQueries)}/${fmtNum(d.totalQueries)}`;
    });

    const text =
      `📱 <b>Quản lý thiết bị (${devices.length})</b>\n` +
      (lines.length > 0 ? lines.join('\n') : 'Chưa ghi nhận thiết bị nào.') +
      `\n\nChọn một thiết bị bên dưới để điều khiển riêng:`;

    const rows = devices.slice(0, 10).map((d) => [
      { text: `⚙️ ${d.name} (${d.ip})`, callback_data: `dev:${d.ip}` },
    ]);
    rows.push([{ text: '⬅️ Quay lại Menu chính', callback_data: 'view:menu' }]);
    return { text, markup: { inline_keyboard: rows } };
  }

  _buildDeviceDetailView(snap, ip) {
    const devices = (snap.dashboard && snap.dashboard.devices) || [];
    const dev = devices.find((d) => d.ip === ip);
    if (!dev) {
      return {
        text: `❌ Không tìm thấy thiết bị với IP <code>${escapeMdHtml(ip)}</code>.`,
        markup: { inline_keyboard: [[{ text: '⬅️ Danh sách thiết bị', callback_data: 'view:devices' }]] },
      };
    }

    const rule = dev.rule || {
      blockedServices: [],
      safeSearch: false,
      schedule: { enabled: false, start: '22:00', end: '06:00', days: [0, 1, 2, 3, 4, 5, 6], mode: 'services' },
    };
    const devSvcs = new Set(rule.blockedServices || []);
    const isLocked = Boolean(
      rule.schedule && rule.schedule.enabled && rule.schedule.mode === 'block_all' && rule.schedule.start === '00:00' && rule.schedule.end === '23:59'
    );

    const text =
      `📱 <b>Thiết bị: ${escapeMdHtml(dev.name)}</b>\n` +
      `• IP: <code>${escapeMdHtml(dev.ip)}</code>` +
      (dev.vendor ? ` • Hãng: <b>${escapeMdHtml(dev.vendor)}</b>` : '') + `\n` +
      `• Truy vấn: <b>${fmtNum(dev.blockedQueries)}</b> chặn / ${fmtNum(dev.totalQueries)} tổng\n` +
      `• Bộ lọc: <b>${dev.bypassed ? 'Đang tạm bỏ qua' : 'Đang bảo vệ'}</b>\n` +
      `• SafeSearch riêng: <b>${rule.safeSearch ? 'Bật' : 'Tắt'}</b>\n` +
      `• Dịch vụ chặn riêng: <b>${devSvcs.size > 0 ? Array.from(devSvcs).join(', ') : 'Không có'}</b>` +
      (rule.schedule && rule.schedule.enabled
        ? `\n• Lịch: <b>${rule.schedule.start}–${rule.schedule.end}</b> (${rule.schedule.mode === 'block_all' ? 'Khóa mạng' : 'Chặn dịch vụ'})`
        : '');

    const quickServices = [
      ['tiktok', 'TikTok'],
      ['facebook', 'Facebook'],
      ['youtube', 'YouTube'],
      ['gaming', 'Game'],
      ['adult', '18+'],
      ['smarttv', 'Smart TV'],
    ];

    const rows = [];
    if (!dev.isLocal) {
      rows.push([
        {
          text: dev.bypassed ? '🛡️ Bật lại lọc cho máy này' : '🟡 Tạm bỏ qua lọc',
          callback_data: `devact:bypass:${ip}:${dev.bypassed ? '0' : '1'}`,
        },
        {
          text: isLocked ? '🔓 Mở khóa mạng' : '🔒 Khóa mạng ngay',
          callback_data: `devact:lock:${ip}:${isLocked ? '0' : '1'}`,
        },
      ]);
    }
    rows.push([
      {
        text: `${rule.safeSearch ? '🟢' : '⚪'} SafeSearch riêng`,
        callback_data: `devact:safe:${ip}:${rule.safeSearch ? '0' : '1'}`,
      },
    ]);

    for (let i = 0; i < quickServices.length; i += 2) {
      rows.push(
        quickServices.slice(i, i + 2).map(([sid, label]) => ({
          text: `${devSvcs.has(sid) ? '🔴' : '⚪'} Chặn ${label}`,
          callback_data: `devact:svc:${ip}:${sid}:${devSvcs.has(sid) ? '0' : '1'}`,
        }))
      );
    }

    rows.push([
      { text: '⬅️ Danh sách thiết bị', callback_data: 'view:devices' },
      { text: '🏠 Menu chính', callback_data: 'view:menu' },
    ]);

    return { text, markup: { inline_keyboard: rows } };
  }

  _buildStatsView(snap) {
    const dash = snap.dashboard;
    const total = dash.sessionStats.totalQueries || 0;
    const blocked = dash.sessionStats.blockedQueries || 0;
    const rate = total > 0 ? ((blocked / total) * 100).toFixed(1) : '0.0';
    const cacheTotal = (dash.status.cache.hits || 0) + (dash.status.cache.misses || 0);
    const cacheRate = cacheTotal > 0 ? Math.round((dash.status.cache.hits / cacheTotal) * 100) : 0;

    const topLines = (dash.topBlocked || [])
      .slice(0, 8)
      .map((item, i) => `${i + 1}. <code>${escapeMdHtml(item.domain)}</code> — <b>${fmtNum(item.count)}</b>`);

    const text =
      `📊 <b>Thống kê NetShield DNS</b>\n\n` +
      `• Phiên này: <b>${fmtNum(blocked)}</b> chặn / <b>${fmtNum(total)}</b> truy vấn (<b>${rate}%</b>)\n` +
      `• Tổng tích lũy: <b>${fmtNum(dash.lifetimeStats.blockedQueries)}</b> chặn / ${fmtNum(dash.lifetimeStats.totalQueries)} truy vấn\n` +
      `• Cache DNS: <b>${fmtNum(dash.status.cache.size)}</b> mục (Hit rate: <b>${cacheRate}%</b>)\n` +
      `• Luật lọc đang nạp: <b>${fmtNum(dash.filterSummary.totalBlockedRules)}</b>\n\n` +
      `<b>Top quảng cáo bị chặn nhiều nhất:</b>\n` +
      (topLines.length > 0 ? topLines.join('\n') : '<i>Chưa có dữ liệu trong phiên này.</i>');

    return {
      text,
      markup: {
        inline_keyboard: [
          [
            { text: '↻ Làm mới', callback_data: 'view:stats' },
            { text: '⬅️ Menu chính', callback_data: 'view:menu' },
          ],
        ],
      },
    };
  }

  _buildLogsView(logs, filterMode = 'all') {
    const lines = (logs || []).slice(0, 12).map((item) => {
      const icon = item.reason === 'phishing' ? '⚠️' : item.status === 'blocked' ? '🔴' : item.status === 'safesearch' ? '🔵' : '🟢';
      const t = new Date(item.timestamp).toLocaleTimeString('vi-VN', { hour12: false });
      const dev = item.isLocal ? 'PC' : item.clientIp;
      return `${icon} <code>${t}</code> [${escapeMdHtml(dev)}] <code>${escapeMdHtml(item.domain)}</code>`;
    });

    const text =
      `📋 <b>Nhật ký DNS mới nhất (${filterMode === 'blocked' ? 'Chỉ đã chặn' : 'Tất cả'})</b>\n\n` +
      (lines.length > 0 ? lines.join('\n') : '<i>Chưa có truy vấn nào.</i>');

    return {
      text,
      markup: {
        inline_keyboard: [
          [
            { text: 'Tất cả', callback_data: 'view:logs:all' },
            { text: 'Chỉ đã chặn', callback_data: 'view:logs:blocked' },
          ],
          [{ text: '⬅️ Menu chính', callback_data: 'view:menu' }],
        ],
      },
    };
  }

  _buildHelpText() {
    return (
      `📖 <b>Danh sách lệnh điều khiển NetShield DNS</b>\n\n` +
      `• /menu — Mở bảng điều khiển nút bấm trực quan\n` +
      `• /status — Xem trạng thái DNS, Wi-Fi &amp; số liệu nhanh\n` +
      `• /on | /off — Bật hoặc tắt chặn quảng cáo DNS\n` +
      `• /pause [5|15|30] — Tạm dừng lọc có hẹn giờ (mặc định 15p)\n` +
      `• /resume — Hủy tạm dừng, bật bảo vệ lại ngay\n` +
      `• /focus [30|60|120|off] — Chế độ Tập trung (chặn MXH, YouTube, Game)\n` +
      `• /wifi [on|off] — Xem IP Wi-Fi hoặc Bật/Tắt chia sẻ Wi-Fi\n` +
      `• /services — Bật/tắt chặn dịch vụ (TikTok, Facebook, 18+, Smart TV...)\n` +
      `• /service &lt;tên&gt; &lt;on|off&gt; — Bật/tắt nhanh dịch vụ (vd: <code>/service tiktok on</code>)\n` +
      `• /devices — Quản lý từng thiết bị (bỏ qua lọc, khóa mạng, chặn dịch vụ riêng)\n` +
      `• /block &lt;domain&gt; | /unblock &lt;domain&gt; — Thêm/xóa Blacklist\n` +
      `• /allow &lt;domain&gt; | /unallow &lt;domain&gt; — Thêm/xóa Whitelist\n` +
      `• /test &lt;domain&gt; — Kiểm tra tên miền có bị chặn không\n` +
      `• /logs [blocked] — Xem 12 truy vấn DNS mới nhất\n` +
      `• /stats — Thống kê chi tiết &amp; Top quảng cáo bị chặn\n` +
      `• /report — Báo cáo 7 ngày &amp; ước tính dữ liệu tiết kiệm\n` +
      `• /update — Cập nhật toàn bộ danh sách chặn từ Internet\n` +
      `• /flush — Xóa bộ nhớ đệm DNS`
    );
  }

  // ---- Incoming Update Dispatcher ----

  async handleUpdate(update) {
    try {
      if (update.callback_query) {
        await this._handleCallback(update.callback_query);
      } else if (update.message && update.message.text) {
        await this._handleMessage(update.message);
      }
    } catch (err) {
      this._logActivity({
        type: 'error',
        from: 'Telegram',
        command: 'Xử lý tin nhắn',
        result: err.message || 'Lỗi không xác định',
        ok: false,
      });
    }
  }

  async _handleMessage(msg) {
    const chatId = String(msg.chat.id);
    const fromUser = msg.from || {};
    const displayName = [fromUser.first_name, fromUser.last_name].filter(Boolean).join(' ') || fromUser.username || `Chat ${chatId}`;
    const username = fromUser.username || '';
    const rawText = String(msg.text || '').trim();
    if (!rawText) return;

    const parts = rawText.split(/\s+/);
    const cmdRaw = parts[0].toLowerCase().split('@')[0];
    const args = parts.slice(1);

    // Handle /pair <code> BEFORE authorization check so owner can pair effortlessly
    if (cmdRaw === '/pair') {
      const code = (args[0] || '').trim();
      if (
        this.pairingCode &&
        this.pairingCode.expiresAt > Date.now() &&
        code === this.pairingCode.code
      ) {
        this.pairingCode = null;
        this.addAllowedUser({ chatId, name: displayName, username });
        this._logActivity({
          type: 'pair',
          from: displayName,
          chatId,
          command: '/pair ******',
          result: 'Ghép nối thành công!',
        });
        const snap = await this.actions.getSnapshot();
        const { text, markup } = this._buildMainMenuView(snap);
        await this.sendMessage(chatId, `✅ <b>Ghép nối thành công!</b> Tài khoản của bạn đã được cấp quyền điều khiển NetShield DNS.\n\n${text}`, markup);
        return;
      }

      this._logActivity({
        type: 'auth',
        from: displayName,
        chatId,
        command: '/pair',
        result: 'Mã ghép nối không hợp lệ hoặc đã hết hạn',
        ok: false,
      });
      await this.sendMessage(
        chatId,
        '❌ Mã ghép nối không chính xác hoặc đã hết hạn.\nHãy nhấn <b>Tạo mã ghép nối</b> trong mục <i>Điều khiển Telegram</i> trên ứng dụng máy tính và thử lại.'
      );
      return;
    }

    // Enforce strict authorization for all other commands
    if (!this.isAuthorized(chatId)) {
      this._logActivity({
        type: 'auth',
        from: displayName,
        chatId,
        command: cmdRaw,
        result: 'Từ chối truy cập (Chat ID chưa được cấp phép)',
        ok: false,
      });
      await this.sendMessage(
        chatId,
        `🔒 Tài khoản này (<code>${escapeMdHtml(chatId)}</code>) chưa được cấp quyền điều khiển NetShield DNS.\n\nĐể kết nối, mở mục <b>Điều khiển Telegram</b> trên máy tính, nhấn <b>Tạo mã ghép nối</b> rồi gửi <code>/pair MÃ_6_SỐ</code> vào đây.`
      );
      return;
    }

    // Dispatch authorized commands
    let logResult = 'OK';
    try {
      switch (cmdRaw) {
        case '/start':
        case '/menu':
        case '/status': {
          const snap = await this.actions.getSnapshot();
          const { text, markup } = this._buildMainMenuView(snap);
          await this.sendMessage(chatId, text, markup);
          logResult = 'Đã gửi bảng điều khiển';
          break;
        }
        case '/help': {
          await this.sendMessage(chatId, this._buildHelpText());
          logResult = 'Đã gửi hướng dẫn';
          break;
        }
        case '/on': {
          const snap = await this.actions.setProtection(true);
          const { text, markup } = this._buildMainMenuView(snap);
          await this.sendMessage(chatId, `🟢 <b>Đã bật chặn quảng cáo DNS!</b>\n\n${text}`, markup);
          logResult = 'Đã bật DNS';
          break;
        }
        case '/off': {
          const snap = await this.actions.setProtection(false);
          const { text, markup } = this._buildMainMenuView(snap);
          await this.sendMessage(chatId, `⚪ <b>Đã tắt chặn quảng cáo DNS.</b>\n\n${text}`, markup);
          logResult = 'Đã tắt DNS';
          break;
        }
        case '/pause': {
          const mins = Math.max(1, Math.min(180, parseInt(args[0], 10) || 15));
          const snap = await this.actions.pauseFor(mins);
          const { text, markup } = this._buildMainMenuView(snap);
          await this.sendMessage(chatId, `⏸️ <b>Đã tạm dừng lọc quảng cáo trong ${mins} phút.</b>\n\n${text}`, markup);
          logResult = `Tạm dừng ${mins} phút`;
          break;
        }
        case '/resume': {
          const snap = await this.actions.resumePause();
          const { text, markup } = this._buildMainMenuView(snap);
          await this.sendMessage(chatId, `▶️ <b>Đã tiếp tục bảo vệ DNS ngay lập tức!</b>\n\n${text}`, markup);
          logResult = 'Đã bật lại bảo vệ';
          break;
        }
        case '/focus': {
          const arg = (args[0] || '').toLowerCase();
          if (arg === 'off' || arg === 'stop') {
            const snap = await this.actions.stopFocus();
            const { text, markup } = this._buildMainMenuView(snap);
            await this.sendMessage(chatId, `⏹️ <b>Đã tắt chế độ Tập trung (Focus Mode).</b>\n\n${text}`, markup);
            logResult = 'Tắt Focus Mode';
          } else {
            const mins = Math.max(5, Math.min(480, parseInt(arg, 10) || 60));
            const snap = await this.actions.startFocus(mins);
            const { text, markup } = this._buildMainMenuView(snap);
            await this.sendMessage(chatId, `🎯 <b>Đã bật chế độ Tập trung trong ${mins} phút!</b>\nĐã tạm chặn MXH, YouTube, mua sắm và game.\n\n${text}`, markup);
            logResult = `Bật Focus ${mins}p`;
          }
          break;
        }
        case '/report': {
          const snap = await this.actions.getSnapshot();
          const { text, markup } = this._buildReportView(snap);
          await this.sendMessage(chatId, text, markup);
          logResult = 'Xem báo cáo 7 ngày';
          break;
        }
        case '/wifi': {
          const mode = (args[0] || '').toLowerCase();
          if (mode === 'on' || mode === 'off') {
            const want = mode === 'on';
            const snap = await this.actions.setWifiShare(want);
            const ip = (snap.network && snap.network.primaryIp) || '127.0.0.1';
            await this.sendMessage(
              chatId,
              want
                ? `📶 <b>Đã bật chia sẻ bộ lọc qua Wi-Fi!</b>\n• Địa chỉ DNS cho điện thoại: <code>${escapeMdHtml(ip)}</code>`
                : '📶 <b>Đã tắt chia sẻ bộ lọc qua Wi-Fi.</b>'
            );
            logResult = want ? 'Bật Wi-Fi Share' : 'Tắt Wi-Fi Share';
          } else {
            const snap = await this.actions.getSnapshot();
            const ip = (snap.network && snap.network.primaryIp) || '127.0.0.1';
            const on = Boolean(snap.config.wifiShareEnabled);
            await this.sendMessage(
              chatId,
              `📶 <b>Chia sẻ Wi-Fi:</b> ${on ? '🟢 Đang bật' : '⚪ Đang tắt'}\n• Địa chỉ DNS: <code>${escapeMdHtml(ip)}</code>\n• Dùng <code>/wifi on</code> hoặc <code>/wifi off</code> để bật/tắt.`
            );
            logResult = 'Xem trạng thái Wi-Fi';
          }
          break;
        }
        case '/services': {
          const snap = await this.actions.getSnapshot();
          const { text, markup } = this._buildServicesView(snap);
          await this.sendMessage(chatId, text, markup);
          logResult = 'Mở danh sách dịch vụ';
          break;
        }
        case '/service': {
          const svcId = (args[0] || '').toLowerCase();
          const stateArg = (args[1] || '').toLowerCase();
          if (!svcId || !['on', 'off'].includes(stateArg)) {
            await this.sendMessage(
              chatId,
              'Cú pháp: <code>/service &lt;tên&gt; &lt;on|off&gt;</code>\nVí dụ: <code>/service tiktok on</code>, <code>/service adult on</code>, <code>/service smarttv on</code>, <code>/service safesearch on</code>\nHoặc gõ /services để bấm nút trực quan.'
            );
            break;
          }
          const enable = stateArg === 'on';
          if (svcId === 'safesearch') {
            await this.actions.setSafeSearch(enable);
            await this.sendMessage(chatId, `✅ Đã <b>${enable ? 'bật' : 'tắt'}</b> Tìm kiếm an toàn (SafeSearch).`);
          } else {
            await this.actions.toggleService(svcId, enable);
            await this.sendMessage(chatId, `✅ Đã <b>${enable ? 'bật chặn' : 'bỏ chặn'}</b> dịch vụ <code>${escapeMdHtml(svcId)}</code>.`);
          }
          logResult = `${svcId} -> ${stateArg}`;
          break;
        }
        case '/devices': {
          const snap = await this.actions.getSnapshot();
          const { text, markup } = this._buildDevicesListView(snap);
          await this.sendMessage(chatId, text, markup);
          logResult = 'Xem danh sách thiết bị';
          break;
        }
        case '/block': {
          if (!args[0]) {
            await this.sendMessage(chatId, 'Cú pháp: <code>/block ads.example.com</code>');
            break;
          }
          const dom = await this.actions.addBlacklist(args[0]);
          await this.sendMessage(chatId, `🚫 Đã thêm <code>${escapeMdHtml(dom)}</code> vào <b>Blacklist</b>.`);
          logResult = `Chặn ${dom}`;
          break;
        }
        case '/unblock': {
          if (!args[0]) {
            await this.sendMessage(chatId, 'Cú pháp: <code>/unblock ads.example.com</code>');
            break;
          }
          await this.actions.removeBlacklist(args[0]);
          await this.sendMessage(chatId, `✅ Đã xóa <code>${escapeMdHtml(args[0])}</code> khỏi Blacklist.`);
          logResult = `Bỏ chặn ${args[0]}`;
          break;
        }
        case '/allow': {
          if (!args[0]) {
            await this.sendMessage(chatId, 'Cú pháp: <code>/allow safe.example.com</code>');
            break;
          }
          const dom = await this.actions.addWhitelist(args[0]);
          await this.sendMessage(chatId, `✅ Đã thêm <code>${escapeMdHtml(dom)}</code> vào <b>Whitelist</b> (ngoại lệ).`);
          logResult = `Cho phép ${dom}`;
          break;
        }
        case '/unallow': {
          if (!args[0]) {
            await this.sendMessage(chatId, 'Cú pháp: <code>/unallow safe.example.com</code>');
            break;
          }
          await this.actions.removeWhitelist(args[0]);
          await this.sendMessage(chatId, `✅ Đã xóa <code>${escapeMdHtml(args[0])}</code> khỏi Whitelist.`);
          logResult = `Xóa whitelist ${args[0]}`;
          break;
        }
        case '/test': {
          if (!args[0]) {
            await this.sendMessage(chatId, 'Cú pháp: <code>/test ads.tiktok.com</code>');
            break;
          }
          const verdict = await this.actions.testDomain(args[0]);
          await this.sendMessage(
            chatId,
            verdict.blocked
              ? `🔴 <b>SẼ BỊ CHẶN:</b> <code>${escapeMdHtml(args[0])}</code>\n• Khớp luật: <code>${escapeMdHtml(verdict.matchedRule || args[0])}</code> (${escapeMdHtml(verdict.reason)})`
              : `🟢 <b>ĐƯỢC CHO PHÉP:</b> <code>${escapeMdHtml(args[0])}</code> (${escapeMdHtml(verdict.reason)})`
          );
          logResult = `Kiểm tra ${args[0]}`;
          break;
        }
        case '/logs': {
          const filterMode = (args[0] || '').toLowerCase() === 'blocked' ? 'blocked' : 'all';
          const logs = await this.actions.getLogs(filterMode);
          const { text, markup } = this._buildLogsView(logs, filterMode);
          await this.sendMessage(chatId, text, markup);
          logResult = `Xem nhật ký (${filterMode})`;
          break;
        }
        case '/stats': {
          const snap = await this.actions.getSnapshot();
          const { text, markup } = this._buildStatsView(snap);
          await this.sendMessage(chatId, text, markup);
          logResult = 'Xem thống kê';
          break;
        }
        case '/update': {
          await this.sendMessage(chatId, '⏳ Đang tải và cập nhật tất cả nguồn bộ lọc quảng cáo...');
          const results = await this.actions.updateBlocklists();
          const okCount = results.filter((r) => r.ok).length;
          await this.sendMessage(chatId, `✅ Đã cập nhật xong <b>${okCount}/${results.length}</b> nguồn bộ lọc.`);
          logResult = `Cập nhật bộ lọc (${okCount}/${results.length})`;
          break;
        }
        case '/flush': {
          await this.actions.flushCache();
          await this.sendMessage(chatId, '🧹 Đã xóa sạch bộ nhớ đệm DNS (App + Windows).');
          logResult = 'Đã xóa cache DNS';
          break;
        }
        default: {
          await this.sendMessage(chatId, 'Không nhận diện được lệnh. Gõ /menu để mở bảng điều khiển nút bấm hoặc /help để xem danh sách lệnh.');
          logResult = 'Lệnh không hợp lệ';
          break;
        }
      }

      this._logActivity({
        type: 'cmd',
        from: displayName,
        chatId,
        command: rawText.slice(0, 80),
        result: logResult,
        ok: true,
      });
    } catch (err) {
      await this.sendMessage(chatId, `❌ Lỗi thực thi: ${escapeMdHtml(err.message)}`);
      this._logActivity({
        type: 'error',
        from: displayName,
        chatId,
        command: rawText.slice(0, 80),
        result: err.message,
        ok: false,
      });
    }
  }

  async _handleCallback(cb) {
    const chatId = String(cb.message && cb.message.chat ? cb.message.chat.id : '');
    const msgId = cb.message ? cb.message.message_id : null;
    const fromUser = cb.from || {};
    const displayName = [fromUser.first_name, fromUser.last_name].filter(Boolean).join(' ') || fromUser.username || `Chat ${chatId}`;
    const data = String(cb.data || '');

    if (!chatId || !this.isAuthorized(chatId)) {
      await this.answerCallback(cb.id, '🔒 Không có quyền truy cập.');
      return;
    }

    try {
      let toast = 'Đã cập nhật';
      let view = null;

      if (data === 'view:menu') {
        const snap = await this.actions.getSnapshot();
        view = this._buildMainMenuView(snap);
        toast = 'Đã làm mới';
      } else if (data === 'view:services') {
        const snap = await this.actions.getSnapshot();
        view = this._buildServicesView(snap);
      } else if (data === 'view:devices') {
        const snap = await this.actions.getSnapshot();
        view = this._buildDevicesListView(snap);
      } else if (data === 'view:stats') {
        const snap = await this.actions.getSnapshot();
        view = this._buildStatsView(snap);
      } else if (data === 'view:report') {
        const snap = await this.actions.getSnapshot();
        view = this._buildReportView(snap);
      } else if (data === 'view:logs' || data === 'view:logs:all' || data === 'view:logs:blocked') {
        const mode = data.endsWith(':blocked') ? 'blocked' : 'all';
        const logs = await this.actions.getLogs(mode);
        view = this._buildLogsView(logs, mode);
      } else if (data === 'act:on') {
        const snap = await this.actions.setProtection(true);
        view = this._buildMainMenuView(snap);
        toast = '🟢 Đã bật DNS';
      } else if (data === 'act:off') {
        const snap = await this.actions.setProtection(false);
        view = this._buildMainMenuView(snap);
        toast = '⚪ Đã tắt DNS';
      } else if (data === 'act:resume') {
        const snap = await this.actions.resumePause();
        view = this._buildMainMenuView(snap);
        toast = '▶️ Đã bật lại bảo vệ';
      } else if (data.startsWith('act:pause:')) {
        const mins = Number(data.split(':')[2]) || 15;
        const snap = await this.actions.pauseFor(mins);
        view = this._buildMainMenuView(snap);
        toast = `⏸️ Tạm dừng ${mins} phút`;
      } else if (data.startsWith('act:focus:')) {
        const mins = Number(data.split(':')[2]) || 60;
        const snap = await this.actions.startFocus(mins);
        view = this._buildMainMenuView(snap);
        toast = `🎯 Tập trung ${mins} phút`;
      } else if (data === 'act:focus_off') {
        const snap = await this.actions.stopFocus();
        view = this._buildMainMenuView(snap);
        toast = '⏹️ Đã tắt chế độ Tập trung';
      } else if (data === 'act:wifi_on' || data === 'act:wifi_off') {
        const want = data === 'act:wifi_on';
        const snap = await this.actions.setWifiShare(want);
        view = this._buildMainMenuView(snap);
        toast = want ? '📶 Đã bật chia sẻ Wi-Fi' : '📶 Đã tắt chia sẻ Wi-Fi';
      } else if (data === 'act:flush') {
        await this.actions.flushCache();
        const snap = await this.actions.getSnapshot();
        view = this._buildMainMenuView(snap);
        toast = '🧹 Đã xóa bộ nhớ đệm DNS';
      } else if (data === 'act:update_lists') {
        await this.answerCallback(cb.id, '⏳ Đang cập nhật các bộ lọc...');
        const results = await this.actions.updateBlocklists();
        const okCount = results.filter((r) => r.ok).length;
        const snap = await this.actions.getSnapshot();
        view = this._buildMainMenuView(snap);
        if (msgId) await this.editMessage(chatId, msgId, `✅ Đã cập nhật ${okCount}/${results.length} bộ lọc!\n\n${view.text}`, view.markup);
        this._logActivity({ type: 'cmd', from: displayName, chatId, command: '[Nút] Cập nhật bộ lọc', result: `${okCount}/${results.length} thành công` });
        return;
      } else if (data.startsWith('svc:')) {
        const [, sid, flag] = data.split(':');
        const enable = flag === '1';
        if (sid === 'safesearch') {
          await this.actions.setSafeSearch(enable);
          toast = enable ? '🟢 Đã bật SafeSearch' : '⚪ Đã tắt SafeSearch';
        } else {
          await this.actions.toggleService(sid, enable);
          toast = enable ? `🔴 Đã chặn ${sid}` : `⚪ Bỏ chặn ${sid}`;
        }
        const snap = await this.actions.getSnapshot();
        view = this._buildServicesView(snap);
      } else if (data.startsWith('dev:')) {
        const ip = data.slice(4);
        const snap = await this.actions.getSnapshot();
        view = this._buildDeviceDetailView(snap, ip);
      } else if (data.startsWith('devact:')) {
        const parts = data.split(':');
        const subAct = parts[1];
        const ip = parts[2];
        if (subAct === 'bypass') {
          const bypass = parts[3] === '1';
          await this.actions.setDeviceBypass(ip, bypass);
          toast = bypass ? '🟡 Đã tạm bỏ qua lọc' : '🛡️ Đã bật lại lọc';
        } else if (subAct === 'lock') {
          const lock = parts[3] === '1';
          const snap0 = await this.actions.getSnapshot();
          const curRule = (snap0.config.deviceRules && snap0.config.deviceRules[ip]) || { blockedServices: [], safeSearch: false };
          await this.actions.updateDeviceRule(ip, {
            ...curRule,
            schedule: lock
              ? { enabled: true, start: '00:00', end: '23:59', days: [0, 1, 2, 3, 4, 5, 6], mode: 'block_all' }
              : { enabled: false, start: '22:00', end: '06:00', days: [0, 1, 2, 3, 4, 5, 6], mode: 'services' },
          });
          toast = lock ? '🔒 Đã khóa mạng thiết bị' : '🔓 Đã mở khóa mạng';
        } else if (subAct === 'safe') {
          const enable = parts[3] === '1';
          const snap0 = await this.actions.getSnapshot();
          const curRule = (snap0.config.deviceRules && snap0.config.deviceRules[ip]) || { blockedServices: [], schedule: { enabled: false } };
          await this.actions.updateDeviceRule(ip, { ...curRule, safeSearch: enable });
          toast = enable ? '🟢 Bật SafeSearch riêng' : '⚪ Tắt SafeSearch riêng';
        } else if (subAct === 'svc') {
          const sid = parts[3];
          const enable = parts[4] === '1';
          const snap0 = await this.actions.getSnapshot();
          const curRule = (snap0.config.deviceRules && snap0.config.deviceRules[ip]) || { blockedServices: [], safeSearch: false, schedule: { enabled: false } };
          const set = new Set(curRule.blockedServices || []);
          if (enable) set.add(sid);
          else set.delete(sid);
          await this.actions.updateDeviceRule(ip, { ...curRule, blockedServices: Array.from(set) });
          toast = enable ? `🔴 Chặn ${sid} cho máy này` : `⚪ Bỏ chặn ${sid}`;
        }
        const snap = await this.actions.getSnapshot();
        view = this._buildDeviceDetailView(snap, ip);
      }

      await this.answerCallback(cb.id, toast);
      if (view && msgId) {
        await this.editMessage(chatId, msgId, view.text, view.markup);
      }
      this._logActivity({
        type: 'cmd',
        from: displayName,
        chatId,
        command: `[Nút] ${data}`,
        result: toast,
      });
    } catch (err) {
      await this.answerCallback(cb.id, `❌ ${err.message}`);
      this._logActivity({
        type: 'error',
        from: displayName,
        chatId,
        command: `[Nút] ${data}`,
        result: err.message,
        ok: false,
      });
    }
  }
}

module.exports = {
  TelegramController,
};
