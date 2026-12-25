'use strict';

(function () {
  const api = window.netshield;
  let appState = null;
  let activeView = 'dashboard';
  let logFilterStatus = 'all';
  let logFilterDevice = 'all';
  let logSearch = '';
  let logPaused = false;
  let queryLogs = [];
  let renamingIp = null;
  let settingsDirty = false;
  let currentTheme = 'dark';

  const $ = (id) => document.getElementById(id);

  function applyThemeUi(theme) {
    const t = theme === 'light' ? 'light' : 'dark';
    currentTheme = t;
    document.documentElement.setAttribute('data-theme', t);

    document.querySelectorAll('[data-theme-choice]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.themeChoice === t);
    });

    if (activeView === 'dashboard' && appState) {
      drawTrafficChart(appState.dashboard.timeline || []);
    }
  }

  function fmtNum(n) {
    return Number(n || 0).toLocaleString('vi-VN');
  }

  function escapeHtml(s) {
    return String(s || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function fmtTime(ts) {
    const d = new Date(ts);
    return d.toLocaleTimeString('vi-VN', { hour12: false });
  }

  function fmtDateTime(iso) {
    if (!iso) return 'Chưa tải';
    try {
      return new Date(iso).toLocaleString('vi-VN', {
        hour: '2-digit',
        minute: '2-digit',
        day: '2-digit',
        month: '2-digit',
      });
    } catch {
      return iso;
    }
  }

  function showToast(msg, type = 'ok') {
    const stack = $('toastStack');
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      setTimeout(() => el.remove(), 220);
    }, 3200);
  }

  function switchView(viewName) {
    activeView = viewName;
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    document.querySelectorAll('.view').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `view-${viewName}`);
    });
    if (viewName === 'logs') {
      loadQueryLogs();
    } else if (viewName === 'dashboard' && appState) {
      drawTrafficChart(appState.dashboard.timeline);
    }
  }

  // ---- Render State ----
  function renderAll(state) {
    appState = state;
    const { config, dashboard, network, systemDnsApplied, serverError, setupServer } = state;
    if (config.theme && config.theme !== currentTheme) {
      applyThemeUi(config.theme);
    }

    const running = Boolean(dashboard.status.running);
    const protectionOn = Boolean(config.protectionEnabled) && running;
    const wifiOn = Boolean(config.wifiShareEnabled) && running;
    const lanIp = network.primaryIp || '127.0.0.1';

    // Titlebar & Sidebar status
    $('brandIcon').classList.toggle('paused', !protectionOn);
    const statusLabel = !running
      ? 'Máy chủ DNS chưa chạy'
      : protectionOn
        ? (wifiOn ? `Đang bảo vệ PC + Wi-Fi (${lanIp})` : 'Đang bảo vệ máy tính này')
        : 'Đang tạm dừng';
    const subEl = $('sidebarSubStatus');
    subEl.textContent = !running
      ? 'Máy chủ DNS chưa chạy'
      : protectionOn
        ? (wifiOn ? 'Đang bảo vệ PC + Wi-Fi' : 'Đang bảo vệ PC')
        : 'Đang tạm dừng';
    subEl.classList.toggle('paused', !protectionOn);

    const tbDot = $('titlebarStatusDot');
    const tbTxt = $('titlebarLiveText');
    if (tbDot) tbDot.classList.toggle('paused', !protectionOn);
    if (tbTxt) tbTxt.textContent = statusLabel;

    const wifiPill = $('navWifiPill');
    wifiPill.textContent = wifiOn ? 'Bật' : 'Tắt';
    wifiPill.classList.toggle('on', wifiOn);

    $('navBlockedBadge').textContent = fmtNum(dashboard.sessionStats.blockedQueries);

    const adminTag = $('sidebarAdminTag');
    adminTag.textContent = network.isAdmin ? 'Admin ✓' : 'Thường';
    adminTag.className = `tag ${network.isAdmin ? 'tag-ok' : 'tag-warn'}`;
    $('sidebarBindAddr').textContent = running ? `${dashboard.status.bindHost}:${dashboard.status.port}` : 'Đã dừng';

    // Banners
    $('bannerAdmin').classList.toggle('hidden', Boolean(network.isAdmin));
    $('bannerError').classList.toggle('hidden', !serverError);
    if (serverError) $('bannerErrorText').textContent = serverError;

    const primaryAdapter = network.primaryAdapter;
    const showPublicWarn =
      wifiOn &&
      primaryAdapter &&
      primaryAdapter.profileCategory &&
      primaryAdapter.profileCategory.toLowerCase() === 'public';
    $('bannerPublicNet').classList.toggle('hidden', !showPublicWarn);

    // Dashboard Hero Cards
    $('toggleProtection').checked = Boolean(config.protectionEnabled);
    $('toggleWifiShare').checked = Boolean(config.wifiShareEnabled);
    $('toggleWifiSharePage').checked = Boolean(config.wifiShareEnabled);

    $('heroProtectionCard').classList.toggle('active-emerald', protectionOn);
    $('heroShieldIcon').classList.toggle('off', !protectionOn);
    $('heroProtectionDesc').textContent = protectionOn
      ? 'Đang chủ động lọc tên miền quảng cáo & trình theo dõi'
      : 'Bộ lọc quảng cáo đang tạm dừng';

    const winDnsPill = $('pillWinDns');
    const isPointingLocal =
      systemDnsApplied || (primaryAdapter && primaryAdapter.isPointingToLocal);
    if (isPointingLocal && protectionOn) {
      winDnsPill.textContent = 'DNS Windows: 127.0.0.1 ✓';
      winDnsPill.className = 'pill pill-ok';
      $('btnQuickApplyWinDns').classList.add('hidden');
    } else {
      winDnsPill.textContent = 'DNS Windows: Mặc định';
      winDnsPill.className = 'pill pill-warn';
      $('btnQuickApplyWinDns').classList.toggle('hidden', !(network.isAdmin && running && protectionOn));
    }

    $('pillRuleCount').textContent = `${fmtNum(dashboard.filterSummary.totalBlockedRules)} luật chặn`;

    $('heroWifiCard').classList.toggle('active-cyan', wifiOn);
    $('heroWifiIcon').classList.toggle('off', !wifiOn);
    $('heroWifiDesc').textContent = wifiOn
      ? `Sẵn sàng chia sẻ trên mạng ${network.ssid || 'LAN/Wi-Fi'}`
      : 'Bật để dùng chung bộ lọc cho iPhone & Android cùng Wi-Fi';
    $('pillWifiIp').textContent = `IP: ${lanIp}`;

    const fwPill = $('pillFirewall');
    fwPill.textContent = network.firewallEnabled ? 'Firewall LAN: Đã mở ✓' : 'Firewall LAN: Đóng';
    fwPill.className = `pill ${network.firewallEnabled ? 'pill-ok' : 'pill-muted'}`;

    // KPIs
    const total = dashboard.sessionStats.totalQueries || 0;
    const blocked = dashboard.sessionStats.blockedQueries || 0;
    const rate = total > 0 ? ((blocked / total) * 100).toFixed(1) : '0.0';
    const cacheTotal = (dashboard.status.cache.hits || 0) + (dashboard.status.cache.misses || 0);
    const cacheRate = cacheTotal > 0 ? Math.round((dashboard.status.cache.hits / cacheTotal) * 100) : 0;

    $('statTotalQueries').textContent = fmtNum(total);
    $('statLifetimeTotal').textContent = fmtNum(dashboard.lifetimeStats.totalQueries);
    $('statCacheHit').textContent = `${cacheRate}%`;
    $('statBlockedQueries').textContent = fmtNum(blocked);
    $('statLifetimeBlocked').textContent = fmtNum(dashboard.lifetimeStats.blockedQueries);
    $('statBlockRate').textContent = `${rate}%`;
    $('statBlockRateBar').style.width = `${Math.min(100, Number(rate))}%`;

    const devices = dashboard.devices || [];
    const phoneCount = devices.filter((d) => !d.isLocal).length;
    $('statDeviceCount').textContent = fmtNum(Math.max(1, devices.length));
    $('statDeviceSub').textContent = phoneCount > 0
      ? `Máy tính này + ${phoneCount} thiết bị Wi-Fi`
      : 'Chỉ máy tính này';

    // Chart & Top Blocked
    if (activeView === 'dashboard') {
      drawTrafficChart(dashboard.timeline || []);
    }
    renderTopBlocked(dashboard.topBlocked || []);

    // Wi-Fi View
    renderWifiView(state);

    // Device filter select in Query Log
    updateDeviceDropdown(devices);

    // Filters View
    renderFiltersView(state);

    // Settings View (only sync when user isn't editing text fields)
    if (!settingsDirty) {
      renderSettingsView(state);
    }
    if (state.updater) {
      renderUpdaterState(state.updater);
    }
    $('cacheStatsText').textContent = `Cache hiện tại: ${fmtNum(dashboard.status.cache.size)} mục • Hit rate: ${cacheRate}%`;
  }

  function renderTopBlocked(items) {
    const el = $('topBlockedList');
    if (!items.length) {
      el.innerHTML = '<div class="empty-state">Chưa có quảng cáo nào bị chặn trong phiên này.</div>';
      return;
    }
    const max = items[0].count || 1;
    el.innerHTML = items
      .map((item) => {
        const pct = Math.max(6, Math.round((item.count / max) * 100));
        return `
          <div class="top-item">
            <div class="top-item-row">
              <span class="top-domain mono" title="${escapeHtml(item.domain)}">${escapeHtml(item.domain)}</span>
              <span class="top-count">${fmtNum(item.count)}</span>
            </div>
            <div class="top-bar-bg"><div class="top-bar-fill" style="width:${pct}%"></div></div>
          </div>`;
      })
      .join('');
  }

  function drawTrafficChart(timeline) {
    const canvas = $('trafficChart');
    if (!canvas) return;
    const rect = canvas.parentElement.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;

    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext('2d');
    ctx.scale(dpr, dpr);

    const W = rect.width;
    const H = rect.height;
    const padL = 36;
    const padR = 12;
    const padT = 14;
    const padB = 26;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    ctx.clearRect(0, 0, W, H);

    const maxVal = Math.max(5, ...timeline.map((b) => (b.allowed || 0) + (b.blocked || 0)));

    const isLight = currentTheme === 'light';
    const gridColor = isLight ? 'rgba(9, 9, 11, 0.08)' : 'rgba(255, 255, 255, 0.08)';
    const labelColor = isLight ? '#6b7280' : '#8a8a96';
    const allowedColor = isLight ? '#0284c7' : '#38bdf8';
    const blockedColor = isLight ? '#e11d48' : '#f43f5e';

    // Horizontal gridlines
    ctx.strokeStyle = gridColor;
    ctx.fillStyle = labelColor;
    ctx.font = '500 11px "Google Sans", "Segoe UI", sans-serif';
    ctx.textAlign = 'right';
    ctx.lineWidth = 1;

    const steps = 4;
    for (let i = 0; i <= steps; i++) {
      const y = padT + (plotH * i) / steps;
      const val = Math.round(maxVal * (1 - i / steps));
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(W - padR, y);
      ctx.stroke();
      ctx.fillText(String(val), padL - 6, y + 4);
    }

    if (!timeline.length) return;
    const slotW = plotW / timeline.length;
    const barW = Math.max(6, Math.min(20, slotW * 0.58));

    timeline.forEach((bucket, idx) => {
      const x = padL + idx * slotW + (slotW - barW) / 2;
      const allowed = bucket.allowed || 0;
      const blocked = bucket.blocked || 0;
      const total = allowed + blocked;

      const totalH = (total / maxVal) * plotH;
      const blockedH = (blocked / maxVal) * plotH;
      const allowedH = Math.max(0, totalH - blockedH);

      // Allowed (bottom bar)
      if (allowedH > 0) {
        ctx.fillStyle = allowedColor;
        ctx.beginPath();
        ctx.roundRect(x, padT + plotH - allowedH, barW, allowedH, [blockedH > 0 ? 0 : 5, blockedH > 0 ? 0 : 5, 2, 2]);
        ctx.fill();
      }
      // Blocked (stacked top bar)
      if (blockedH > 0) {
        ctx.fillStyle = blockedColor;
        ctx.beginPath();
        ctx.roundRect(x, padT + plotH - allowedH - blockedH, barW, blockedH, [5, 5, 0, 0]);
        ctx.fill();
      }

      // X-axis labels every 4 buckets
      if (idx % 4 === 0 || idx === timeline.length - 1) {
        const d = new Date(bucket.ts);
        const label = `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
        ctx.fillStyle = labelColor;
        ctx.textAlign = 'center';
        ctx.fillText(label, x + barW / 2, H - 7);
      }
    });
  }

  function renderWifiView(state) {
    const { config, dashboard, network, setupServer } = state;
    const wifiOn = Boolean(config.wifiShareEnabled) && dashboard.status.running;
    const lanIp = network.primaryIp || '127.0.0.1';

    const statusPill = $('wifiPageStatusPill');
    statusPill.textContent = wifiOn ? 'Đang phát chia sẻ ✓' : 'Đang tắt';
    statusPill.className = `pill ${wifiOn ? 'pill-cyan' : 'pill-muted'}`;

    $('wifiLanIpBig').textContent = lanIp;
    $('wifiSsidLabel').textContent = network.ssid || (network.primaryAdapter ? network.primaryAdapter.name : 'Mạng cục bộ');
    $('wifiDnsPortLabel').textContent = String(dashboard.status.port || config.dnsPort || 53);

    const prof = network.primaryAdapter ? network.primaryAdapter.profileCategory : 'Không rõ';
    const profMap = { Private: 'Riêng tư (Private) ✓', DomainAuthenticated: 'Domain ✓', Public: 'Công cộng (Public) ⚠️' };
    $('wifiProfileLabel').textContent = profMap[prof] || prof;

    document.querySelectorAll('.inline-ip').forEach((el) => {
      el.textContent = lanIp;
    });

    const qrImg = $('wifiQrImg');
    const qrPh = $('wifiQrPlaceholder');
    if (wifiOn && setupServer.qrDataUrl && setupServer.url) {
      qrImg.src = setupServer.qrDataUrl;
      qrImg.classList.remove('hidden');
      qrPh.classList.add('hidden');
      $('wifiSetupUrl').textContent = setupServer.url;
    } else {
      qrImg.classList.add('hidden');
      qrPh.classList.remove('hidden');
      qrPh.textContent = wifiOn
        ? 'Không tìm thấy IP mạng Wi-Fi cục bộ'
        : 'Bật Chia sẻ Wi-Fi để tạo mã QR kết nối điện thoại';
      $('wifiSetupUrl').textContent = setupServer.url || 'Chưa kích hoạt';
    }

    $('wifiFirewallHint').textContent = network.firewallEnabled
      ? `Firewall LAN đang mở an toàn (chỉ cho LocalSubnet) trên cổng DNS ${dashboard.status.port} và trang QR ${setupServer.port}.`
      : 'Khi bật Chia sẻ Wi-Fi (với quyền Admin), ứng dụng sẽ tự động mở Windows Firewall cho điện thoại trong cùng mạng LAN.';

    // Devices table
    const devices = dashboard.devices || [];
    const tbody = $('devicesTableBody');
    if (!devices.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">Chưa có thiết bị nào gửi truy vấn DNS.</td></tr>';
      return;
    }

    tbody.innerHTML = devices
      .map((d) => {
        const rate = d.totalQueries > 0 ? ((d.blockedQueries / d.totalQueries) * 100).toFixed(1) : '0.0';
        const badge = d.bypassed
          ? '<span class="pill pill-warn">Tạm bỏ qua lọc</span>'
          : d.active
            ? '<span class="pill pill-ok">Đang bảo vệ</span>'
            : '<span class="pill pill-muted">Không hoạt động</span>';
        const actions = d.isLocal
          ? '<span class="muted small">Máy chủ chính</span>'
          : `<button class="btn btn-ghost btn-xs" data-act="rename-dev" data-ip="${escapeHtml(d.ip)}" data-name="${escapeHtml(d.name)}">Đổi tên</button>
             <button class="btn ${d.bypassed ? 'btn-primary' : 'btn-secondary'} btn-xs" data-act="bypass-dev" data-ip="${escapeHtml(d.ip)}" data-bypass="${d.bypassed ? '0' : '1'}">${d.bypassed ? 'Bật lọc' : 'Tạm bỏ qua'}</button>`;
        return `
          <tr>
            <td><strong>${escapeHtml(d.name)}</strong></td>
            <td class="mono">${escapeHtml(d.ip)}</td>
            <td>${fmtNum(d.totalQueries)}</td>
            <td style="color:#fda4af;font-weight:600">${fmtNum(d.blockedQueries)}</td>
            <td>${rate}%</td>
            <td>${badge}</td>
            <td class="text-right">${actions}</td>
          </tr>`;
      })
      .join('');
  }

  function updateDeviceDropdown(devices) {
    const sel = $('logDeviceSelect');
    const prev = sel.value;
    const opts = ['<option value="all">Tất cả thiết bị</option>'];
    for (const d of devices) {
      opts.push(`<option value="${escapeHtml(d.ip)}">${escapeHtml(d.name)} (${escapeHtml(d.ip)})</option>`);
    }
    sel.innerHTML = opts.join('');
    if ([...sel.options].some((o) => o.value === prev)) {
      sel.value = prev;
    }
  }

  // ---- Query Logs ----
  async function loadQueryLogs() {
    queryLogs = await api.getQueryLog({
      search: logSearch,
      status: logFilterStatus,
      clientIp: logFilterDevice,
      limit: 200,
    });
    renderQueryLogs();
  }

  function getDeviceLabel(ip, isLocal) {
    if (isLocal || ip === '127.0.0.1') return 'Máy tính này';
    const aliases = (appState && appState.config && appState.config.deviceAliases) || {};
    return aliases[ip] || ip;
  }

  function renderQueryLogs() {
    const tbody = $('queryLogBody');
    if (!queryLogs.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">Không có truy vấn nào khớp bộ lọc.</td></tr>';
      return;
    }

    const reasonMap = {
      blocklist: 'Danh sách chặn',
      builtin: 'Bộ lọc mặc định',
      blacklist: 'Blacklist riêng',
      whitelist: 'Whitelist riêng',
      'list-exception': 'Ngoại lệ bộ lọc',
      'self-test': 'Kiểm tra điện thoại',
      cache: 'Bộ nhớ đệm',
      'device-bypass': 'Thiết bị bỏ qua',
      paused: 'Đang tạm dừng',
      clean: 'Hợp lệ',
    };

    tbody.innerHTML = queryLogs
      .map((row) => {
        let badge = '<span class="pill pill-ok">Cho phép</span>';
        if (row.status === 'blocked') badge = '<span class="pill pill-danger">Đã chặn</span>';
        else if (row.status === 'cached') badge = '<span class="pill pill-cyan">Cache</span>';
        else if (row.status === 'bypassed') badge = '<span class="pill pill-warn">Bỏ qua</span>';
        else if (row.status === 'error') badge = '<span class="pill pill-warn">Lỗi DNS</span>';

        const ruleHint = row.matchedRule && row.matchedRule !== row.domain
          ? `${reasonMap[row.reason] || row.reason} (${row.matchedRule})`
          : (reasonMap[row.reason] || row.reason || '');

        const actionBtn = row.status === 'blocked'
          ? `<button class="btn btn-ghost btn-xs" data-act="quick-allow" data-domain="${escapeHtml(row.domain)}">Cho phép</button>`
          : `<button class="btn btn-danger-ghost btn-xs" data-act="quick-block" data-domain="${escapeHtml(row.domain)}">Chặn</button>`;

        return `
          <tr>
            <td class="mono small muted">${fmtTime(row.timestamp)}</td>
            <td class="small" title="${escapeHtml(row.clientIp)}">${escapeHtml(getDeviceLabel(row.clientIp, row.isLocal))}</td>
            <td class="domain-cell mono" title="${escapeHtml(row.domain)}">
              ${escapeHtml(row.domain)}
              <span class="rule-sub">${escapeHtml(ruleHint)}</span>
            </td>
            <td class="mono small muted">${escapeHtml(row.qtype)}</td>
            <td>${badge}</td>
            <td class="mono small muted">${row.latencyMs} ms</td>
            <td class="text-right">${actionBtn}</td>
          </tr>`;
      })
      .join('');
  }

  // ---- Filters View ----
  function renderFiltersView(state) {
    const { config, dashboard } = state;
    $('filterTotalCount').textContent = fmtNum(dashboard.filterSummary.totalBlockedRules);

    const listEl = $('blocklistSourcesList');
    const sources = config.blocklistSources || [];
    listEl.innerHTML = sources
      .map((s) => {
        const delBtn = s.builtin
          ? ''
          : `<button class="btn btn-danger-ghost btn-xs" data-act="remove-source" data-id="${escapeHtml(s.id)}">Xóa</button>`;
        return `
          <div class="source-item">
            <div class="source-info">
              <div class="source-title">
                <span>${escapeHtml(s.name)}</span>
                <span class="pill ${s.enabled ? 'pill-ok' : 'pill-muted'}">${fmtNum(s.domainCount)} tên miền</span>
              </div>
              <div class="source-desc">${escapeHtml(s.description || s.url)}</div>
              <div class="source-meta">
                <span>Cập nhật: ${fmtDateTime(s.lastUpdated)}</span>
                <span class="mono">${escapeHtml(s.url)}</span>
                ${s.lastError ? `<span class="source-err">Lỗi: ${escapeHtml(s.lastError)}</span>` : ''}
              </div>
            </div>
            <div class="source-controls">
              <button class="btn btn-secondary btn-xs" data-act="update-source" data-id="${escapeHtml(s.id)}">Cập nhật</button>
              ${delBtn}
              <label class="switch">
                <input type="checkbox" data-act="toggle-source" data-id="${escapeHtml(s.id)}" ${s.enabled ? 'checked' : ''}>
                <span class="slider"></span>
              </label>
            </div>
          </div>`;
      })
      .join('');

    const blacklist = config.customBlacklist || [];
    $('blacklistCount').textContent = String(blacklist.length);
    $('blacklistItems').innerHTML = blacklist.length
      ? blacklist
          .map(
            (d) => `<span class="chip mono">${escapeHtml(d)} <button data-act="del-black" data-domain="${escapeHtml(d)}" title="Xóa">×</button></span>`
          )
          .join('')
      : '<div class="muted small">Chưa có tên miền chặn riêng nào.</div>';

    const whitelist = config.customWhitelist || [];
    $('whitelistCount').textContent = String(whitelist.length);
    $('whitelistItems').innerHTML = whitelist.length
      ? whitelist
          .map(
            (d) => `<span class="chip mono">${escapeHtml(d)} <button data-act="del-white" data-domain="${escapeHtml(d)}" title="Xóa">×</button></span>`
          )
          .join('')
      : '<div class="muted small">Chưa có tên miền ngoại lệ nào.</div>';
  }

  // ---- Settings View ----
  function renderSettingsView(state) {
    const cfg = state.config;
    $('selUpstreamPreset').value = cfg.upstreamPreset || 'cloudflare';
    $('selUpstreamMode').value = cfg.upstreamMode || 'udp';
    $('inpCustomPrimary').value = cfg.customUpstreamPrimary || '1.1.1.1';
    $('inpCustomSecondary').value = cfg.customUpstreamSecondary || '8.8.8.8';
    $('inpCustomDoh').value = cfg.customDohUrl || 'https://1.1.1.1/dns-query';
    $('selBlockMode').value = cfg.blockResponseMode || 'null';
    $('customUpstreamBox').classList.toggle('hidden', cfg.upstreamPreset !== 'custom');

    $('chkAutoWinDns').checked = Boolean(cfg.autoSetWindowsDns);
    $('chkBlockIpv6').checked = Boolean(cfg.blockIpv6Leak);
    $('chkAutoFirewall').checked = Boolean(cfg.autoManageFirewall);
    $('chkMinimizeTray').checked = Boolean(cfg.minimizeToTrayOnClose);
    $('chkAutoUpdate').checked = Boolean(cfg.autoUpdateLists);
    $('chkAutoAppUpdate').checked = cfg.autoCheckAppUpdates !== false;
    $('inpGithubToken').value = cfg.githubToken || '';
    $('inpDnsPort').value = cfg.dnsPort || 53;
    $('inpSetupPort').value = cfg.setupServerPort || 8530;
  }

  function fmtBytes(bytes) {
    const b = Number(bytes || 0);
    if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MB`;
    if (b >= 1024) return `${(b / 1024).toFixed(0)} KB`;
    return `${b} B`;
  }

  function renderUpdaterState(u) {
    if (!u) return;
    const statusPill = $('updateStatusPill');
    const headline = $('updateHeadline');
    const detail = $('updateDetailText');
    const archPill = $('updateArchPill');
    const btnCheck = $('btnCheckUpdate');
    const btnDownload = $('btnDownloadUpdate');
    const btnCancel = $('btnCancelDownload');
    const btnInstall = $('btnInstallUpdate');
    const progWrap = $('updateProgressWrap');
    const notesBox = $('updateNotesBox');
    const navDot = $('navUpdateDot');

    archPill.textContent = u.archLabel || 'win64';

    const hasNew = u.status === 'available' || u.status === 'downloading' || u.status === 'downloaded';
    if (navDot) navDot.classList.toggle('hidden', !hasNew);

    btnCheck.disabled = u.status === 'checking' || u.status === 'downloading';
    btnCheck.textContent = u.status === 'checking' ? 'Đang kiểm tra...' : 'Kiểm tra cập nhật';
    btnDownload.classList.toggle('hidden', u.status !== 'available');
    btnCancel.classList.toggle('hidden', u.status !== 'downloading');
    btnInstall.classList.toggle('hidden', u.status !== 'downloaded');
    progWrap.classList.toggle('hidden', u.status !== 'downloading');

    if (u.status === 'checking') {
      statusPill.textContent = 'Đang kiểm tra';
      statusPill.className = 'pill pill-cyan';
      headline.textContent = `Phiên bản hiện tại: v${u.currentVersion}`;
      detail.textContent = 'Đang kết nối tới GitHub Releases...';
    } else if (u.status === 'up-to-date') {
      statusPill.textContent = `v${u.currentVersion} • Mới nhất ✓`;
      statusPill.className = 'pill pill-ok';
      headline.textContent = `Bạn đang dùng phiên bản mới nhất (v${u.currentVersion})`;
      detail.textContent = u.lastCheckedAt ? `Kiểm tra lúc ${fmtDateTime(u.lastCheckedAt)}` : '';
    } else if (u.status === 'available') {
      statusPill.textContent = `Có bản mới v${u.latestVersion}`;
      statusPill.className = 'pill pill-ok';
      headline.textContent = `Đã có bản cập nhật mới: v${u.latestVersion}`;
      const sizeStr = u.asset && u.asset.size ? ` (${fmtBytes(u.asset.size)})` : '';
      detail.textContent = u.asset
        ? `Tệp cài đặt phù hợp: ${u.asset.name}${sizeStr}`
        : `Phiên bản hiện tại v${u.currentVersion} → v${u.latestVersion}`;
      btnDownload.textContent = `Tải về v${u.latestVersion}`;
    } else if (u.status === 'downloading') {
      const pct = (u.progress && u.progress.percent) || 0;
      statusPill.textContent = `Đang tải ${pct}%`;
      statusPill.className = 'pill pill-cyan';
      headline.textContent = `Đang tải bản cài đặt v${u.latestVersion || ''}`;
      detail.textContent = u.asset ? u.asset.name : 'Đang tải tệp cài đặt...';
      $('updateProgressLabel').textContent = u.progress && u.progress.total
        ? `Đã tải ${fmtBytes(u.progress.transferred)} / ${fmtBytes(u.progress.total)}`
        : `Đã tải ${fmtBytes(u.progress && u.progress.transferred)}`;
      $('updateProgressPct').textContent = `${pct}%`;
      $('updateProgressFill').style.width = `${pct}%`;
    } else if (u.status === 'downloaded') {
      statusPill.textContent = `Sẵn sàng cài v${u.latestVersion}`;
      statusPill.className = 'pill pill-ok';
      headline.textContent = `Đã tải xong NetShield DNS v${u.latestVersion}`;
      detail.textContent = 'Nhấn "Cài đặt & Khởi động lại" — DNS Windows sẽ được tự động khôi phục an toàn trước khi nâng cấp.';
    } else if (u.status === 'error') {
      statusPill.textContent = 'Lỗi kiểm tra';
      statusPill.className = 'pill pill-warn';
      headline.textContent = `Phiên bản hiện tại: v${u.currentVersion}`;
      detail.textContent = u.error || 'Không thể kiểm tra bản cập nhật.';
      if (u.needsAuthHint) {
        $('ghTokenForm').classList.remove('hidden');
      }
    } else {
      statusPill.textContent = `v${u.currentVersion}`;
      statusPill.className = 'pill';
      headline.textContent = `Phiên bản hiện tại: v${u.currentVersion}`;
      detail.textContent = 'Nhấn "Kiểm tra cập nhật" để tìm phiên bản mới trên GitHub.';
    }

    if (hasNew && u.releaseNotes) {
      notesBox.classList.remove('hidden');
      $('updateNotesTitle').textContent = u.releaseName || `Ghi chú phiên bản v${u.latestVersion}`;
      $('updateNotesBody').textContent = u.releaseNotes;
    } else {
      notesBox.classList.add('hidden');
    }
  }

  // ---- Wire Events ----
  function bindEvents() {
    // Theme switching (Titlebar pill + Settings cards)
    document.querySelectorAll('[data-theme-choice]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const next = btn.dataset.themeChoice === 'light' ? 'light' : 'dark';
        if (next === currentTheme) return;
        applyThemeUi(next);
        await api.updateSettings({ theme: next });
        showToast(next === 'light' ? 'Đã chuyển sang giao diện Sáng (nền trắng).' : 'Đã chuyển sang giao diện Tối (nền đen).');
      });
    });

    // Sidebar navigation
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.dataset.view));
    });
    $('btnGoWifiSetup').addEventListener('click', () => switchView('wifi'));
    $('btnGoLogs').addEventListener('click', () => switchView('logs'));

    // Window & system actions
    $('btnHideTray').addEventListener('click', () => api.minimizeToTray());
    $('btnQuitApp').addEventListener('click', () => api.quitApp());
    $('btnElevateAdmin').addEventListener('click', async () => {
      const res = await api.relaunchAsAdmin();
      if (res && res.cancelled) {
        showToast('Bạn đã hủy yêu cầu cấp quyền Administrator.', 'err');
      } else if (res && !res.ok && res.error) {
        showToast(res.error, 'err');
      }
    });
    $('btnRetryDns').addEventListener('click', async () => {
      const res = await api.restartDnsServer();
      if (res.ok) showToast('Đã khởi động lại máy chủ DNS thành công.');
      else showToast(res.error || 'Không thể khởi động DNS.', 'err');
    });
    $('btnRefreshAll').addEventListener('click', async () => {
      const s = await api.refreshNetwork();
      renderAll(s);
      showToast('Đã cập nhật trạng thái mạng.');
    });
    $('btnRefreshWifi').addEventListener('click', async () => {
      const s = await api.refreshNetwork();
      renderAll(s);
      showToast('Đã quét lại địa chỉ IP Wi-Fi.');
    });
    $('btnSetNetPrivate').addEventListener('click', async () => {
      const idx = appState && appState.network && appState.network.primaryAdapter && appState.network.primaryAdapter.ifIndex;
      if (idx === undefined) return;
      try {
        await api.setNetworkPrivate(idx);
        showToast('Đã chuyển mạng sang Riêng tư (Private).');
      } catch (err) {
        showToast(err.message, 'err');
      }
    });

    // Core protection & Wi-Fi sharing switches
    $('toggleProtection').addEventListener('change', async (e) => {
      const enabled = e.target.checked;
      try {
        const s = await api.setProtection(enabled);
        renderAll(s);
        showToast(enabled ? 'Đã bật chặn quảng cáo DNS.' : 'Đã tạm dừng chặn quảng cáo DNS.');
      } catch (err) {
        showToast(err.message, 'err');
      }
    });

    const handleWifiToggle = async (e) => {
      const enabled = e.target.checked;
      try {
        const s = await api.setWifiShare(enabled);
        renderAll(s);
        showToast(enabled ? 'Đã bật chia sẻ bộ lọc qua Wi-Fi!' : 'Đã tắt chia sẻ bộ lọc qua Wi-Fi.');
      } catch (err) {
        showToast(err.message, 'err');
      }
    };
    $('toggleWifiShare').addEventListener('change', handleWifiToggle);
    $('toggleWifiSharePage').addEventListener('change', handleWifiToggle);

    $('btnQuickApplyWinDns').addEventListener('click', async () => {
      try {
        await api.applyWindowsDns();
        showToast('Đã chuyển DNS Windows sang 127.0.0.1.');
      } catch (err) {
        showToast(err.message, 'err');
      }
    });

    // Copy buttons
    $('btnCopyLanIp').addEventListener('click', async () => {
      const ip = (appState && appState.network && appState.network.primaryIp) || '';
      await api.copyText(ip);
      showToast(`Đã sao chép địa chỉ DNS: ${ip}`);
    });
    $('btnCopySetupUrl').addEventListener('click', async () => {
      const url = (appState && appState.setupServer && appState.setupServer.url) || '';
      if (!url) return;
      await api.copyText(url);
      showToast('Đã sao chép đường dẫn trang hướng dẫn.');
    });

    // Phone OS Guide Tabs
    document.querySelectorAll('#view-wifi .seg-tab[data-os]').forEach((tab) => {
      tab.addEventListener('click', () => {
        document.querySelectorAll('#view-wifi .seg-tab[data-os]').forEach((t) => t.classList.remove('active'));
        tab.classList.add('active');
        $('osGuideIos').classList.toggle('hidden', tab.dataset.os !== 'ios');
        $('osGuideAndroid').classList.toggle('hidden', tab.dataset.os !== 'android');
      });
    });

    // Devices Table delegated actions
    $('devicesTableBody').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-act]');
      if (!btn) return;
      const act = btn.dataset.act;
      const ip = btn.dataset.ip;
      if (act === 'rename-dev') {
        renamingIp = ip;
        $('renameModalIp').textContent = `Địa chỉ IP: ${ip}`;
        const existing = (appState && appState.config.deviceAliases && appState.config.deviceAliases[ip]) || '';
        $('renameModalInput').value = existing;
        $('renameModal').classList.remove('hidden');
        $('renameModalInput').focus();
      } else if (act === 'bypass-dev') {
        const bypass = btn.dataset.bypass === '1';
        await api.setDeviceBypass(ip, bypass);
        showToast(bypass ? `Đã tạm bỏ qua lọc cho ${ip}.` : `Đã bật lại bộ lọc cho ${ip}.`);
      }
    });

    $('btnRenameCancel').addEventListener('click', () => {
      $('renameModal').classList.add('hidden');
      renamingIp = null;
    });
    $('btnRenameSave').addEventListener('click', async () => {
      if (!renamingIp) return;
      await api.renameDevice(renamingIp, $('renameModalInput').value);
      $('renameModal').classList.add('hidden');
      renamingIp = null;
      showToast('Đã cập nhật tên thiết bị.');
    });

    // Query Log filters & actions
    $('logSearchInput').addEventListener('input', (e) => {
      logSearch = e.target.value;
      loadQueryLogs();
    });
    $('logStatusFilter').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-status]');
      if (!btn) return;
      document.querySelectorAll('#logStatusFilter .seg-tab').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      logFilterStatus = btn.dataset.status;
      loadQueryLogs();
    });
    $('logDeviceSelect').addEventListener('change', (e) => {
      logFilterDevice = e.target.value;
      loadQueryLogs();
    });
    $('chkPauseLog').addEventListener('change', (e) => {
      logPaused = e.target.checked;
    });
    $('btnClearLogs').addEventListener('click', async () => {
      await api.clearLogs();
      queryLogs = [];
      renderQueryLogs();
      showToast('Đã xóa nhật ký và bộ đếm phiên.');
    });

    $('queryLogBody').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-act]');
      if (!btn) return;
      const dom = btn.dataset.domain;
      try {
        if (btn.dataset.act === 'quick-block') {
          await api.addBlacklist(dom);
          showToast(`Đã thêm "${dom}" vào danh sách chặn.`);
        } else if (btn.dataset.act === 'quick-allow') {
          await api.addWhitelist(dom);
          showToast(`Đã thêm "${dom}" vào danh sách ngoại lệ.`);
        }
      } catch (err) {
        showToast(err.message, 'err');
      }
    });

    // Domain Tester
    const runDomainTest = async () => {
      const dom = $('testerDomainInput').value.trim();
      const box = $('testerResult');
      if (!dom) {
        box.classList.add('hidden');
        return;
      }
      const res = await api.testDomain(dom);
      box.classList.remove('hidden', 'blocked', 'allowed');
      box.classList.add(res.blocked ? 'blocked' : 'allowed');
      box.innerHTML = res.blocked
        ? `<strong>🛡️ SẼ BỊ CHẶN</strong> — Tên miền <code>${escapeHtml(dom)}</code> khớp quy tắc <code>${escapeHtml(res.matchedRule || dom)}</code> (${escapeHtml(res.reason)}).`
        : `<strong>✅ ĐƯỢC CHO PHÉP</strong> — Tên miền <code>${escapeHtml(dom)}</code> không nằm trong danh sách chặn (${escapeHtml(res.reason)}).`;
    };
    $('btnTestDomain').addEventListener('click', runDomainTest);
    $('testerDomainInput').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') runDomainTest();
    });

    // Blocklist source management
    $('btnToggleAddSource').addEventListener('click', () => {
      $('addSourceForm').classList.toggle('hidden');
    });
    $('btnSaveNewSource').addEventListener('click', async () => {
      const name = $('newSourceName').value.trim();
      const url = $('newSourceUrl').value.trim();
      try {
        $('btnSaveNewSource').disabled = true;
        await api.addBlocklistSource(name, url);
        $('newSourceName').value = '';
        $('newSourceUrl').value = '';
        $('addSourceForm').classList.add('hidden');
        showToast('Đã thêm nguồn bộ lọc mới!');
      } catch (err) {
        showToast(err.message, 'err');
      } finally {
        $('btnSaveNewSource').disabled = false;
      }
    });

    $('btnUpdateAllLists').addEventListener('click', async () => {
      const btn = $('btnUpdateAllLists');
      btn.disabled = true;
      $('listUpdateBanner').classList.remove('hidden');
      $('listUpdateText').textContent = 'Đang tải và phân tích các bộ lọc quảng cáo...';
      try {
        const results = await api.updateAllBlocklists();
        const okCount = results.filter((r) => r.ok).length;
        showToast(`Đã cập nhật thành công ${okCount}/${results.length} bộ lọc.`);
      } catch (err) {
        showToast(err.message, 'err');
      } finally {
        btn.disabled = false;
        $('listUpdateBanner').classList.add('hidden');
      }
    });

    $('blocklistSourcesList').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-act]');
      if (!btn) return;
      const id = btn.dataset.id;
      if (btn.dataset.act === 'update-source') {
        btn.disabled = true;
        btn.textContent = 'Đang tải...';
        try {
          const res = await api.updateBlocklistSource(id);
          showToast(`Cập nhật xong: ${fmtNum(res.domainCount)} tên miền.`);
        } catch (err) {
          showToast(`Lỗi tải bộ lọc: ${err.message}`, 'err');
        } finally {
          btn.disabled = false;
          btn.textContent = 'Cập nhật';
        }
      } else if (btn.dataset.act === 'remove-source') {
        await api.removeBlocklistSource(id);
        showToast('Đã xóa nguồn bộ lọc.');
      }
    });

    $('blocklistSourcesList').addEventListener('change', async (e) => {
      const inp = e.target.closest('input[data-act="toggle-source"]');
      if (!inp) return;
      await api.toggleBlocklistSource(inp.dataset.id, inp.checked);
      showToast(inp.checked ? 'Đã bật bộ lọc.' : 'Đã tắt bộ lọc.');
    });

    // Blacklist & Whitelist
    const addBlack = async () => {
      const inp = $('inputAddBlacklist');
      try {
        const res = await api.addBlacklist(inp.value);
        inp.value = '';
        showToast(`Đã chặn tên miền "${res.domain}".`);
      } catch (err) {
        showToast(err.message, 'err');
      }
    };
    $('btnAddBlacklist').addEventListener('click', addBlack);
    $('inputAddBlacklist').addEventListener('keydown', (e) => { if (e.key === 'Enter') addBlack(); });

    const addWhite = async () => {
      const inp = $('inputAddWhitelist');
      try {
        const res = await api.addWhitelist(inp.value);
        inp.value = '';
        showToast(`Đã thêm "${res.domain}" vào Whitelist.`);
      } catch (err) {
        showToast(err.message, 'err');
      }
    };
    $('btnAddWhitelist').addEventListener('click', addWhite);
    $('inputAddWhitelist').addEventListener('keydown', (e) => { if (e.key === 'Enter') addWhite(); });

    $('blacklistItems').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-act="del-black"]');
      if (!btn) return;
      await api.removeBlacklist(btn.dataset.domain);
      showToast(`Đã bỏ chặn "${btn.dataset.domain}".`);
    });
    $('whitelistItems').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-act="del-white"]');
      if (!btn) return;
      await api.removeWhitelist(btn.dataset.domain);
      showToast(`Đã xóa "${btn.dataset.domain}" khỏi Whitelist.`);
    });

    // Settings
    $('selUpstreamPreset').addEventListener('change', (e) => {
      settingsDirty = true;
      $('customUpstreamBox').classList.toggle('hidden', e.target.value !== 'custom');
    });
    ['selUpstreamMode', 'selBlockMode', 'inpCustomPrimary', 'inpCustomSecondary', 'inpCustomDoh', 'inpDnsPort', 'inpSetupPort'].forEach((id) => {
      $(id).addEventListener('input', () => { settingsDirty = true; });
      $(id).addEventListener('change', () => { settingsDirty = true; });
    });

    $('btnSaveUpstream').addEventListener('click', async () => {
      settingsDirty = false;
      await api.updateSettings({
        upstreamPreset: $('selUpstreamPreset').value,
        upstreamMode: $('selUpstreamMode').value,
        customUpstreamPrimary: $('inpCustomPrimary').value.trim() || '1.1.1.1',
        customUpstreamSecondary: $('inpCustomSecondary').value.trim() || '8.8.8.8',
        customDohUrl: $('inpCustomDoh').value.trim() || 'https://1.1.1.1/dns-query',
        blockResponseMode: $('selBlockMode').value,
      });
      showToast('Đã lưu cấu hình DNS thượng nguồn.');
    });

    $('btnSavePorts').addEventListener('click', async () => {
      const dnsPort = Number($('inpDnsPort').value);
      const setupServerPort = Number($('inpSetupPort').value);
      if (!dnsPort || dnsPort < 1 || dnsPort > 65535 || !setupServerPort || setupServerPort < 1024) {
        showToast('Số cổng không hợp lệ.', 'err');
        return;
      }
      settingsDirty = false;
      await api.updateSettings({ dnsPort, setupServerPort });
      showToast('Đã áp dụng cấu hình cổng mạng mới.');
    });

    const instantToggle = (id, key) => {
      $(id).addEventListener('change', async (e) => {
        await api.updateSettings({ [key]: e.target.checked });
        showToast('Đã lưu tùy chọn.');
      });
    };
    instantToggle('chkAutoWinDns', 'autoSetWindowsDns');
    instantToggle('chkBlockIpv6', 'blockIpv6Leak');
    instantToggle('chkAutoFirewall', 'autoManageFirewall');
    instantToggle('chkMinimizeTray', 'minimizeToTrayOnClose');
    instantToggle('chkAutoUpdate', 'autoUpdateLists');
    instantToggle('chkAutoAppUpdate', 'autoCheckAppUpdates');

    // App Updater actions
    $('btnCheckUpdate').addEventListener('click', async () => {
      const uState = await api.checkUpdates();
      renderUpdaterState(uState);
      if (uState.status === 'up-to-date') showToast('Bạn đang dùng phiên bản mới nhất.');
      else if (uState.status === 'available') showToast(`Đã tìm thấy phiên bản mới v${uState.latestVersion}!`);
      else if (uState.status === 'error') showToast(uState.error || 'Không kiểm tra được cập nhật.', 'err');
    });

    $('btnDownloadUpdate').addEventListener('click', async () => {
      const uState = await api.downloadUpdate();
      renderUpdaterState(uState);
      if (uState.status === 'downloaded') showToast('Đã tải xong bản cài đặt! Nhấn Cài đặt để nâng cấp.');
      else if (uState.status === 'error') showToast(uState.error || 'Lỗi khi tải bản cập nhật.', 'err');
    });

    $('btnCancelDownload').addEventListener('click', async () => {
      const uState = await api.cancelUpdateDownload();
      renderUpdaterState(uState);
      showToast('Đã hủy tải bản cập nhật.');
    });

    $('btnInstallUpdate').addEventListener('click', async () => {
      try {
        await api.installUpdate();
        showToast('Đang khởi chạy trình cài đặt và thoát ứng dụng...');
      } catch (err) {
        showToast(err.message, 'err');
      }
    });

    $('btnOpenReleasePage').addEventListener('click', () => {
      const url = (appState && appState.updater && appState.updater.releaseUrl) || 'https://github.com/huythuanmkt/NetShield/releases';
      api.openExternal(url);
    });

    $('btnToggleGhToken').addEventListener('click', () => {
      $('ghTokenForm').classList.toggle('hidden');
    });

    $('btnSaveGhToken').addEventListener('click', async () => {
      const token = $('inpGithubToken').value.trim();
      await api.updateSettings({ githubToken: token });
      showToast(token ? 'Đã lưu GitHub Token.' : 'Đã xóa GitHub Token.');
    });

    $('btnFlushCache').addEventListener('click', async () => {
      await api.flushDnsCache();
      showToast('Đã xóa sạch bộ nhớ đệm DNS của ứng dụng và Windows.');
    });
    $('btnApplyWinDnsManual').addEventListener('click', async () => {
      try {
        await api.applyWindowsDns();
        showToast('Đã đặt DNS Windows về 127.0.0.1.');
      } catch (err) {
        showToast(err.message, 'err');
      }
    });
    $('btnRestoreWinDnsManual').addEventListener('click', async () => {
      try {
        await api.restoreWindowsDns();
        showToast('Đã khôi phục DNS gốc của Windows!');
      } catch (err) {
        showToast(err.message, 'err');
      }
    });

    window.addEventListener('resize', () => {
      if (activeView === 'dashboard' && appState) {
        drawTrafficChart(appState.dashboard.timeline || []);
      }
    });
  }

  // ---- Init & Subscriptions ----
  async function init() {
    bindEvents();

    api.onStateUpdate((state) => {
      renderAll(state);
    });

    api.onQueryBatch((batch) => {
      if (activeView !== 'logs' || logPaused) return;
      const q = logSearch.trim().toLowerCase();
      let changed = false;
      for (const item of batch) {
        if (logFilterStatus === 'blocked' && item.status !== 'blocked') continue;
        if (logFilterStatus === 'allowed' && item.status === 'blocked') continue;
        if (logFilterDevice !== 'all' && item.clientIp !== logFilterDevice) continue;
        if (q && !item.domain.includes(q) && !item.clientIp.includes(q)) continue;
        queryLogs.unshift(item);
        changed = true;
      }
      if (changed) {
        if (queryLogs.length > 200) queryLogs.length = 200;
        renderQueryLogs();
      }
    });

    api.onUpdateProgress((info) => {
      $('listUpdateBanner').classList.remove('hidden');
      $('listUpdateText').textContent = `Đang tải (${info.index + 1}/${info.total}): ${info.source.name}...`;
    });

    api.onAppUpdateState((uState) => {
      if (appState) appState.updater = uState;
      renderUpdaterState(uState);
    });

    const initialState = await api.getState();
    renderAll(initialState);
  }

  init();
})();
