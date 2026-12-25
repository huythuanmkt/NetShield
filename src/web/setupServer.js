'use strict';

const fs = require('fs');
const path = require('path');
const http = require('http');
const { isPrivateLanIp, normalizeIp } = require('../dns/dnsServer');

const FONTS_DIR = path.join(__dirname, '..', '..', 'assets', 'fonts');
const FONTS_CSS_PATH = path.join(__dirname, '..', 'renderer', 'fonts.css');

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderMobileSetupPage({ serverIp, dnsPort, setupPort, ssid, protectionEnabled, defaultTheme = 'dark' }) {
  const safeIp = escapeHtml(serverIp);
  const safeSsid = escapeHtml(ssid || 'Wi-Fi hiện tại');
  const safeTheme = defaultTheme === 'light' ? 'light' : 'dark';
  const statusBadge = protectionEnabled
    ? '<span class="badge badge-ok">● Đang hoạt động</span>'
    : '<span class="badge badge-warn">● Đang tạm dừng</span>';

  return `<!DOCTYPE html>
<html lang="vi" data-theme="${safeTheme}">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0">
  <title>NetShield DNS — Kết nối chặn quảng cáo qua Wi-Fi</title>
  <link rel="stylesheet" href="/fonts.css">
  <style>
    :root, [data-theme="dark"] {
      --bg: #000000;
      --card: #0e0e11;
      --recessed: #050507;
      --border: rgba(255,255,255,0.1);
      --text: #fafafa;
      --soft: #d4d4d8;
      --muted: #8a8a96;
      --accent: #10b981;
      --accent-text: #34d399;
      --accent-soft: rgba(16,185,129,0.14);
      --cyan-text: #38bdf8;
      --cyan-soft: rgba(14,165,233,0.14);
      --warn-text: #fbbf24;
      --warn-soft: rgba(245,158,11,0.14);
      --danger-text: #fb7185;
      --danger-soft: rgba(244,63,94,0.14);
      --btn-bg: #ffffff;
      --btn-text: #000000;
    }
    [data-theme="light"] {
      --bg: #ffffff;
      --card: #ffffff;
      --recessed: #f4f5f7;
      --border: #e5e7eb;
      --text: #09090b;
      --soft: #3f3f46;
      --muted: #6b7280;
      --accent: #059669;
      --accent-text: #047857;
      --accent-soft: #ecfdf5;
      --cyan-text: #0369a1;
      --cyan-soft: #f0f9ff;
      --warn-text: #b45309;
      --warn-soft: #fffbeb;
      --danger-text: #be123c;
      --danger-soft: #fff1f2;
      --btn-bg: #09090b;
      --btn-text: #ffffff;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: 'Google Sans', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      min-height: 100vh;
      padding: 18px 14px 44px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }
    .wrap { max-width: 520px; margin: 0 auto; }
    .topbar { display: flex; justify-content: flex-end; margin-bottom: 8px; }
    .theme-pill {
      border: 1px solid var(--border); background: var(--card); color: var(--text);
      border-radius: 999px; padding: 6px 13px; font-size: 12px; font-weight: 600; cursor: pointer;
    }
    .hero { text-align: center; margin-bottom: 20px; }
    .logo {
      width: 56px; height: 56px; margin: 0 auto 12px; border-radius: 16px;
      background: linear-gradient(135deg, #10b981, #0ea5e9);
      display: flex; align-items: center; justify-content: center;
      color: #fff; font-size: 26px; box-shadow: 0 8px 24px rgba(16,185,129,0.28);
    }
    h1 { font-size: 23px; font-weight: 700; letter-spacing: -0.025em; }
    .sub { color: var(--muted); font-size: 13.5px; margin-top: 4px; }
    .badge {
      display: inline-block; padding: 4px 12px; border-radius: 999px;
      font-size: 12px; font-weight: 600; margin-top: 10px;
    }
    .badge-ok { background: var(--accent-soft); color: var(--accent-text); }
    .badge-warn { background: var(--warn-soft); color: var(--warn-text); }

    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 18px;
      padding: 18px;
      margin-bottom: 14px;
      box-shadow: 0 4px 18px rgba(0,0,0,0.06);
    }
    .label { font-size: 11.5px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); margin-bottom: 10px; }
    .ip-row {
      display: flex; align-items: center; justify-content: space-between; gap: 10px;
      background: var(--recessed); border: 1px solid var(--border); border-radius: 14px; padding: 13px 15px;
    }
    .ip-val { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 23px; font-weight: 700; color: var(--accent-text); }
    .btn {
      font-family: inherit; border: none; border-radius: 999px; padding: 10px 16px;
      font-size: 13.5px; font-weight: 600; cursor: pointer; transition: transform 0.12s ease;
    }
    .btn:active { transform: scale(0.97); }
    .btn-primary { background: var(--btn-bg); color: var(--btn-text); }
    .btn-full { width: 100%; padding: 13px; font-size: 14.5px; margin-top: 8px; }

    .tabs { display: flex; gap: 6px; margin-bottom: 15px; background: var(--recessed); padding: 4px; border-radius: 999px; border: 1px solid var(--border); }
    .tab {
      flex: 1; padding: 8px; text-align: center; border-radius: 999px;
      color: var(--muted); font-weight: 600; font-size: 13.5px; cursor: pointer;
    }
    .tab.active { background: var(--card); color: var(--text); box-shadow: 0 1px 4px rgba(0,0,0,0.14); }
    .steps { list-style: none; counter-reset: st; }
    .steps li {
      counter-increment: st; position: relative; padding-left: 34px; margin-bottom: 13px; font-size: 14px; color: var(--soft);
    }
    .steps li::before {
      content: counter(st); position: absolute; left: 0; top: 1px;
      width: 24px; height: 24px; border-radius: 50%;
      background: var(--cyan-soft); color: var(--cyan-text); font-weight: 700; font-size: 12px;
      display: flex; align-items: center; justify-content: center;
    }
    .tip {
      font-size: 12.5px; color: var(--warn-text); background: var(--warn-soft);
      border-radius: 12px; padding: 10px 12px; margin-top: 10px;
    }
    .test-box {
      margin-top: 12px; padding: 13px; border-radius: 12px; font-size: 13.5px;
      background: var(--recessed); border: 1px solid var(--border); display: none;
    }
    .test-box.ok { background: var(--accent-soft); color: var(--accent-text); display: block; }
    .test-box.fail { background: var(--danger-soft); color: var(--danger-text); display: block; }
    .test-box.info { background: var(--cyan-soft); color: var(--cyan-text); display: block; }
    .hidden { display: none; }
    code { background: var(--accent-soft); color: var(--accent-text); padding: 1px 6px; border-radius: 6px; font-family: monospace; font-weight: 600; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="topbar">
      <button class="theme-pill" id="themeBtn" onclick="toggleTheme()">Đổi giao diện Sáng / Tối</button>
    </div>

    <div class="hero">
      <div class="logo">🛡️</div>
      <h1>NetShield DNS</h1>
      <div class="sub">Chia sẻ bộ lọc quảng cáo trên mạng <strong>${safeSsid}</strong></div>
      ${statusBadge}
    </div>

    <div class="card">
      <div class="label">Địa chỉ máy chủ DNS (IP máy tính)</div>
      <div class="ip-row">
        <span class="ip-val" id="dnsIp">${safeIp}</span>
        <button class="btn btn-primary" id="copyBtn" onclick="copyIp()">Sao chép IP</button>
      </div>
      ${dnsPort !== 53 ? `<div class="tip">Lưu ý: Máy chủ DNS đang chạy trên cổng tùy chỉnh <code>${dnsPort}</code>. Điện thoại yêu cầu cổng chuẩn <code>53</code> để kết nối.</div>` : ''}
    </div>

    <div class="card">
      <div class="label">Hướng dẫn cài đặt nhanh</div>
      <div class="tabs">
        <div class="tab active" id="tabIos" onclick="switchOs('ios')">iPhone / iPad</div>
        <div class="tab" id="tabAndroid" onclick="switchOs('android')">Android</div>
        <div class="tab" id="tabTv" onclick="switchOs('tv')">Smart TV</div>
      </div>

      <div id="guideIos">
        <ol class="steps">
          <li>Mở <strong>Cài đặt (Settings)</strong> → chọn <strong>Wi-Fi</strong>.</li>
          <li>Nhấn vào biểu tượng chữ <strong>(i)</strong> bên cạnh mạng <strong>${safeSsid}</strong>.</li>
          <li>Cuộn xuống chọn <strong>Định cấu hình DNS (Configure DNS)</strong> → chọn <strong>Thủ công (Manual)</strong>.</li>
          <li>Xóa các máy chủ DNS cũ (nếu có), nhấn <strong>Thêm máy chủ</strong> và nhập <code>${safeIp}</code> → nhấn <strong>Lưu (Save)</strong>.</li>
        </ol>
        <div class="tip">💡 Mẹo: Nếu Safari bật <em>iCloud Private Relay</em>, một số truy vấn có thể đi qua máy chủ Apple thay vì DNS Wi-Fi.</div>
      </div>

      <div id="guideAndroid" class="hidden">
        <ol class="steps">
          <li>Mở <strong>Cài đặt (Settings)</strong> → <strong>Wi-Fi / Mạng &amp; Internet</strong>.</li>
          <li>Nhấn giữ hoặc chọn biểu tượng bánh răng <strong>⚙️</strong> ở mạng <strong>${safeSsid}</strong> → nhấn biểu tượng <strong>Chỉnh sửa (✏️)</strong>.</li>
          <li>Mở <strong>Cài đặt IP (IP settings)</strong> → chuyển từ <em>DHCP</em> sang <strong>Tĩnh (Static)</strong> (giữ nguyên IP &amp; Gateway hiện có).</li>
          <li>Tại mục <strong>DNS 1</strong>, nhập <code>${safeIp}</code> (xóa trống DNS 2 hoặc nhập lại <code>${safeIp}</code>) → nhấn <strong>Lưu</strong>.</li>
        </ol>
        <div class="tip">💡 Quan trọng trên Android: Vào <strong>Cài đặt → Mạng → DNS riêng tư (Private DNS)</strong> và chọn <strong>Tắt (Off)</strong> để điện thoại ưu tiên bộ lọc Wi-Fi này.</div>
      </div>

      <div id="guideTv" class="hidden">
        <ol class="steps">
          <li><strong>Samsung TV:</strong> Cài đặt → Tổng quát → Mạng → Trạng thái mạng → Cài đặt IP → Cài đặt DNS: <strong>Nhập thủ công</strong> → nhập <code>${safeIp}</code>.</li>
          <li><strong>LG WebOS TV:</strong> Cài đặt → Mạng → Kết nối Wi-Fi → Chỉnh sửa → bỏ chọn <em>Tự động</em> → nhập Máy chủ DNS: <code>${safeIp}</code>.</li>
          <li><strong>Android TV / Google TV:</strong> Cài đặt → Mạng &amp; Internet → chọn Wi-Fi → Cài đặt IP → <strong>Tĩnh (Static)</strong> → nhập DNS 1: <code>${safeIp}</code>.</li>
        </ol>
        <div class="tip">💡 Nhớ bật mục <strong>Chặn quảng cáo Smart TV</strong> trong tab <em>Dịch vụ &amp; Gia đình</em> trên máy tính để lọc quảng cáo màn hình chính của TV.</div>
      </div>
    </div>

    <div class="card">
      <div class="label">Kiểm tra kết nối chặn quảng cáo</div>
      <p style="font-size: 13.5px; color: var(--muted); margin-bottom: 10px;">
        Sau khi đã nhập DNS <code>${safeIp}</code> ở trên, nhấn nút bên dưới để xác nhận điện thoại đang được lọc quảng cáo qua máy tính:
      </p>
      <button class="btn btn-primary btn-full" onclick="runCheck()">Kiểm tra kết nối ngay</button>
      <div id="testResult" class="test-box"></div>
    </div>
  </div>

  <script>
    const SERVER_IP = ${JSON.stringify(serverIp)};
    const SETUP_PORT = ${Number(setupPort) || 8530};

    if (/android/i.test(navigator.userAgent)) switchOs('android');

    function toggleTheme() {
      const cur = document.documentElement.getAttribute('data-theme') || 'dark';
      document.documentElement.setAttribute('data-theme', cur === 'dark' ? 'light' : 'dark');
    }

    function switchOs(os) {
      document.getElementById('tabIos').classList.toggle('active', os === 'ios');
      document.getElementById('tabAndroid').classList.toggle('active', os === 'android');
      document.getElementById('tabTv').classList.toggle('active', os === 'tv');
      document.getElementById('guideIos').classList.toggle('hidden', os !== 'ios');
      document.getElementById('guideAndroid').classList.toggle('hidden', os !== 'android');
      document.getElementById('guideTv').classList.toggle('hidden', os !== 'tv');
    }

    function copyIp() {
      const btn = document.getElementById('copyBtn');
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(SERVER_IP).then(() => {
          btn.textContent = 'Đã sao chép ✓';
          setTimeout(() => btn.textContent = 'Sao chép IP', 2000);
        }).catch(fallbackCopy);
      } else {
        fallbackCopy();
      }
      function fallbackCopy() {
        const ta = document.createElement('textarea');
        ta.value = SERVER_IP;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
        btn.textContent = 'Đã sao chép ✓';
        setTimeout(() => btn.textContent = 'Sao chép IP', 2000);
      }
    }

    async function probeUrl(url, timeoutMs) {
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), timeoutMs);
      try {
        const res = await fetch(url, { mode: 'cors', cache: 'no-store', signal: ctrl.signal });
        clearTimeout(t);
        return res.ok;
      } catch (e) {
        clearTimeout(t);
        return false;
      }
    }

    async function runCheck() {
      const box = document.getElementById('testResult');
      box.className = 'test-box info';
      box.innerHTML = '⏳ Đang kiểm tra định tuyến DNS và bộ lọc quảng cáo...';

      const statusProbeOk = await probeUrl('http://status.netshield.local:' + SETUP_PORT + '/api/ping?t=' + Date.now(), 2500);
      const adBlocked = !(await probeUrl('http://adtest.netshield.local:' + SETUP_PORT + '/api/ping?t=' + Date.now(), 2000));

      let serverCheck = { seenByDns: false, protectionEnabled: false, clientIp: '' };
      try {
        const r = await fetch('/api/check?t=' + Date.now(), { cache: 'no-store' });
        serverCheck = await r.json();
      } catch (e) {}

      if ((statusProbeOk || serverCheck.seenByDns) && adBlocked && serverCheck.protectionEnabled) {
        box.className = 'test-box ok';
        box.innerHTML =
          '<strong>✅ Kết nối thành công! Điện thoại của bạn đang được bảo vệ.</strong><br>' +
          '• Địa chỉ IP điện thoại: <code>' + (serverCheck.clientIp || 'LAN') + '</code><br>' +
          '• Định tuyến DNS qua PC: <strong>Đã xác nhận</strong><br>' +
          '• Chặn tên miền quảng cáo thử nghiệm: <strong>Đã chặn (0.0.0.0)</strong>';
      } else if (!serverCheck.protectionEnabled) {
        box.className = 'test-box fail';
        box.innerHTML = '<strong>⚠️ Bộ lọc trên máy tính đang tạm dừng.</strong><br>Hãy bật công tắc bảo vệ trên ứng dụng NetShield DNS máy tính rồi thử lại.';
      } else {
        box.className = 'test-box fail';
        box.innerHTML =
          '<strong>❌ Chưa thấy lưu lượng DNS từ điện thoại.</strong><br>' +
          'Hãy đảm bảo bạn đã:<br>' +
          '1. Nhập đúng DNS <code>' + SERVER_IP + '</code> (và xóa DNS dự phòng khác).<br>' +
          '2. Tắt <em>DNS riêng tư (Private DNS)</em> trên Android.<br>' +
          '3. Tắt rồi bật lại Wi-Fi trên điện thoại để áp dụng DNS mới.';
      }
    }
  </script>
</body>
</html>`;
}

class SetupServer {
  constructor({ store, dnsServer, getNetworkContext }) {
    this.store = store;
    this.dnsServer = dnsServer;
    this.getNetworkContext = getNetworkContext;
    this.server = null;
    this.running = false;
    this.port = 8530;
  }

  async start(port) {
    if (this.running) await this.stop();
    this.port = port !== undefined ? port : (this.store.get('setupServerPort') || 8530);

    this.server = http.createServer((req, res) => {
      this._handleRequest(req, res);
    });

    await new Promise((resolve, reject) => {
      const onError = (err) => {
        this.server.removeListener('listening', onListening);
        reject(err);
      };
      const onListening = () => {
        this.server.removeListener('error', onError);
        const addr = this.server.address();
        this.port = addr.port;
        resolve();
      };
      this.server.once('error', onError);
      this.server.once('listening', onListening);
      this.server.listen(this.port, '0.0.0.0');
    });

    this.server.on('error', () => {});
    this.running = true;
    return { running: true, port: this.port };
  }

  async stop() {
    this.running = false;
    if (!this.server) return;
    const srv = this.server;
    this.server = null;
    await new Promise((resolve) => {
      try {
        srv.close(() => resolve());
      } catch {
        resolve();
      }
    });
  }

  _handleRequest(req, res) {
    const clientIp = normalizeIp(req.socket.remoteAddress);
    if (!isPrivateLanIp(clientIp)) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Forbidden: Local network only.');
      return;
    }

    const urlPath = (req.url || '/').split('?')[0];

    // Serve bundled Google Sans CSS & WOFF2 fonts locally to the phone!
    if (urlPath === '/fonts.css') {
      try {
        const css = fs.readFileSync(FONTS_CSS_PATH, 'utf8').replace(/\.\.\/\.\.\/assets\/fonts\//g, '/fonts/');
        res.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8', 'Cache-Control': 'public, max-age=86400' });
        res.end(css);
      } catch {
        res.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8' });
        res.end('');
      }
      return;
    }

    if (urlPath.startsWith('/fonts/')) {
      const fileName = path.basename(urlPath);
      if (/^[a-z0-9-]+\.woff2$/i.test(fileName)) {
        const fullPath = path.join(FONTS_DIR, fileName);
        if (fs.existsSync(fullPath)) {
          res.writeHead(200, { 'Content-Type': 'font/woff2', 'Cache-Control': 'public, max-age=86400' });
          fs.createReadStream(fullPath).pipe(res);
          return;
        }
      }
      res.writeHead(404);
      res.end();
      return;
    }

    if (urlPath === '/api/ping') {
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': 'no-store',
      });
      res.end(JSON.stringify({ ok: true, service: 'netshield-dns' }));
      return;
    }

    if (urlPath === '/api/check') {
      const ctx = this.getNetworkContext ? this.getNetworkContext() : {};
      const seenByDns = this.dnsServer ? this.dnsServer.hasRecentQueriesFrom(clientIp, 180000) : false;
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(
        JSON.stringify({
          ok: true,
          clientIp,
          seenByDns,
          protectionEnabled: Boolean(this.store.get('protectionEnabled')),
          wifiShareEnabled: Boolean(this.store.get('wifiShareEnabled')),
          serverLanIp: ctx.primaryIp || '127.0.0.1',
        })
      );
      return;
    }

    const ctx = this.getNetworkContext ? this.getNetworkContext() : {};
    const html = renderMobileSetupPage({
      serverIp: ctx.primaryIp || '127.0.0.1',
      dnsPort: this.dnsServer ? this.dnsServer.port : 53,
      setupPort: this.port,
      ssid: ctx.ssid || null,
      protectionEnabled: Boolean(this.store.get('protectionEnabled')),
      defaultTheme: this.store.get('theme') || 'dark',
    });
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
    });
    res.end(html);
  }
}

module.exports = {
  SetupServer,
};
