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
  let editingRuleIp = null;
  let settingsDirty = false;
  let telegramTokenDirty = false;
  let tgDigestTimeDirty = false;
  let currentTheme = 'dark';
  let sidebarCollapsed = false;
  let chartRange = 'live'; // 'live' | '7d' | '30d'
  let lastDiagnostics = null;
  let pauseCountdownTimer = null;
  let focusCountdownTimer = null;
  let pairCountdownTimer = null;

  const $ = (id) => document.getElementById(id);

  function applySidebarUi(collapsed) {
    sidebarCollapsed = Boolean(collapsed);
    const sb = $('sidebar');
    const btn = $('btnToggleSidebar');
    const chk = $('chkSidebarCollapsed');
    if (sb) sb.classList.toggle('collapsed', sidebarCollapsed);
    if (btn) btn.classList.toggle('active', sidebarCollapsed);
    if (chk) chk.checked = sidebarCollapsed;
    if (activeView === 'dashboard' && appState) {
      setTimeout(() => drawTrafficChart(appState.dashboard), 240);
    }
  }

  function switchSettingsTab(tabName) {
    document.querySelectorAll('#settingsSubnav .settings-tab').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.stab === tabName);
    });
    document.querySelectorAll('#view-settings .settings-panel').forEach((panel) => {
      panel.classList.toggle('active', panel.id === `stab-${tabName}`);
    });
  }

  function fmtCountdown(ms) {
    const secTotal = Math.max(0, Math.ceil(ms / 1000));
    const m = Math.floor(secTotal / 60);
    const s = secTotal % 60;
    return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  }

  function applyThemeUi(theme) {
    const t = theme === 'light' ? 'light' : 'dark';
    currentTheme = t;
    document.documentElement.setAttribute('data-theme', t);

    document.querySelectorAll('[data-theme-choice]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.themeChoice === t);
    });

    if (activeView === 'dashboard' && appState) {
      drawTrafficChart(appState.dashboard);
    }
  }

  function fmtNum(n) {
    return Number(n || 0).toLocaleString('vi-VN');
  }

  function fmtDataSize(bytes) {
    const b = Number(bytes || 0);
    if (b >= 1024 * 1024 * 1024) return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
    if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MB`;
    if (b >= 1024) return `${(b / 1024).toFixed(0)} KB`;
    return `${b} B`;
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
      drawTrafficChart(appState.dashboard);
    } else if (viewName === 'wifi' && appState) {
      renderWifiView(appState);
    } else if (viewName === 'services' && appState) {
      renderServicesView(appState);
    }
  }

  function renderFocusBar(focusUntil) {
    const bar = $('focusModeBar');
    if (!bar) return;
    const isActive = Boolean(focusUntil && focusUntil > Date.now());
    bar.classList.toggle('active', isActive);
    $('pillFocusCountdown').classList.toggle('hidden', !isActive);
    $('focusPresetBtns').classList.toggle('hidden', isActive);
    $('btnStopFocus').classList.toggle('hidden', !isActive);

    if (focusCountdownTimer) {
      clearInterval(focusCountdownTimer);
      focusCountdownTimer = null;
    }

    if (isActive) {
      const updateText = () => {
        if (!appState || !appState.focusUntil || appState.focusUntil <= Date.now()) {
          clearInterval(focusCountdownTimer);
          focusCountdownTimer = null;
          return;
        }
        const rem = fmtCountdown(appState.focusUntil - Date.now());
        $('pillFocusCountdown').textContent = `Tập trung • còn ${rem}`;
        $('focusModeDesc').textContent = `Đang chặn mạng xã hội, YouTube, mua sắm & game — tự động mở lại sau ${rem}`;
      };
      updateText();
      focusCountdownTimer = setInterval(updateText, 1000);
    } else {
      $('focusModeDesc').textContent = 'Tạm chặn nhanh TikTok, Facebook, Instagram, YouTube, Mua sắm & Game trong 1 chạm';
    }
  }

  function renderDashboardStats(dashboard) {
    if (!dashboard) return;
    $('navBlockedBadge').textContent = fmtNum(dashboard.sessionStats.blockedQueries);
    $('pillRuleCount').textContent = `${fmtNum(dashboard.filterSummary.totalBlockedRules)} luật chặn`;

    const total = dashboard.sessionStats.totalQueries || 0;
    const blocked = dashboard.sessionStats.blockedQueries || 0;
    const rate = total > 0 ? ((blocked / total) * 100).toFixed(1) : '0.0';
    const cacheStats = (dashboard.status && dashboard.status.cache) || {};
    const cacheTotal = (cacheStats.hits || 0) + (cacheStats.misses || 0);
    const cacheRate = cacheTotal > 0 ? Math.round(((cacheStats.hits || 0) / cacheTotal) * 100) : 0;

    $('statTotalQueries').textContent = fmtNum(total);
    $('statLifetimeTotal').textContent = fmtNum(dashboard.lifetimeStats.totalQueries);
    $('statCacheHit').textContent = `${cacheRate}%`;
    $('statBlockedQueries').textContent = fmtNum(blocked);
    $('statLifetimeBlocked').textContent = fmtNum(dashboard.lifetimeStats.blockedQueries);
    const savedEl = $('statSavedData');
    if (savedEl) savedEl.textContent = fmtDataSize(dashboard.lifetimeStats.estimatedSavedBytes || 0);
    $('statBlockRate').textContent = `${rate}%`;
    $('statBlockRateBar').style.width = `${Math.min(100, Number(rate))}%`;

    const devices = dashboard.devices || [];
    const phoneCount = devices.filter((d) => !d.isLocal).length;
    $('statDeviceCount').textContent = fmtNum(Math.max(1, devices.length));
    $('statDeviceSub').textContent = phoneCount > 0
      ? `Máy tính này + ${phoneCount} thiết bị Wi-Fi`
      : 'Chỉ máy tính này';

    if (activeView === 'dashboard') {
      drawTrafficChart(dashboard);
    }
    renderTopBlocked(dashboard.topBlocked || []);

    const pruned = (dashboard.filterSummary && dashboard.filterSummary.prunedSubdomainsCount) || 0;
    const staleHits = cacheStats.staleHits || 0;
    const negHits = cacheStats.negativeHits || 0;
    const extraParts = [];
    if (staleHits > 0) extraParts.push(`Tối ưu: ${fmtNum(staleHits)}`);
    if (negHits > 0) extraParts.push(`NXDOMAIN: ${fmtNum(negHits)}`);
    if (pruned > 0) extraParts.push(`Đã tối ưu RAM: -${fmtNum(pruned)} miền trùng`);
    $('cacheStatsText').textContent =
      `Cache hiện tại: ${fmtNum(cacheStats.size || 0)} mục • Hit rate: ${cacheRate}%` +
      (extraParts.length ? ` • ${extraParts.join(' • ')}` : '');
  }

  function applyStatsTick(tick) {
    if (!appState || !tick || !tick.dashboard) return;
    appState.dashboard = tick.dashboard;
    appState.pausedUntil = tick.pausedUntil || null;
    appState.focusUntil = tick.focusUntil || null;

    renderFocusBar(appState.focusUntil);
    renderDashboardStats(tick.dashboard);
    updateDeviceDropdown(tick.dashboard.devices || []);

    if (activeView === 'wifi') {
      renderWifiView(appState);
    } else if (activeView === 'services') {
      renderServicesView(appState);
    }
  }

  // ---- Render State ----
  function renderAll(state) {
    appState = state;
    const {
      config,
      dashboard,
      network,
      systemDnsApplied,
      serverError,
      setupServer,
      pausedUntil,
      focusUntil,
      ipChangeAlert,
      securityAlerts,
    } = state;
    if (config.theme && config.theme !== currentTheme) {
      applyThemeUi(config.theme);
    }
    if (Boolean(config.sidebarCollapsed) !== sidebarCollapsed) {
      applySidebarUi(Boolean(config.sidebarCollapsed));
    }

    const running = Boolean(dashboard.status.running);
    const isTimedPaused = Boolean(pausedUntil && pausedUntil > Date.now());
    const protectionOn = Boolean(config.protectionEnabled) && running && !isTimedPaused;
    const wifiOn = Boolean(config.wifiShareEnabled) && running;
    const lanIp = network.primaryIp || '127.0.0.1';

    // Titlebar & Sidebar status
    $('brandIcon').classList.toggle('paused', !protectionOn);
    const statusLabel = !running
      ? 'Máy chủ DNS chưa chạy'
      : isTimedPaused
        ? `Tạm dừng (còn ${fmtCountdown(pausedUntil - Date.now())})`
        : protectionOn
          ? (wifiOn ? `Đang bảo vệ PC + Wi-Fi (${lanIp})` : 'Đang bảo vệ máy tính này')
          : 'Đang tạm dừng';
    const subEl = $('sidebarSubStatus');
    subEl.textContent = !running
      ? 'Máy chủ DNS chưa chạy'
      : isTimedPaused
        ? `Tạm dừng (${fmtCountdown(pausedUntil - Date.now())})`
        : protectionOn
          ? (wifiOn ? 'Đang bảo vệ PC + Wi-Fi' : 'Đang bảo vệ PC')
          : 'Đang tạm dừng';
    subEl.classList.toggle('paused', !protectionOn);

    const tbDot = $('titlebarStatusDot');
    const tbTxt = $('titlebarLiveText');
    if (tbDot) tbDot.classList.toggle('paused', !protectionOn);
    if (tbTxt) tbTxt.textContent = statusLabel;

    // Live countdown ticker when timed pause is active
    if (pauseCountdownTimer) {
      clearInterval(pauseCountdownTimer);
      pauseCountdownTimer = null;
    }
    if (isTimedPaused) {
      pauseCountdownTimer = setInterval(() => {
        if (!appState || !appState.pausedUntil || appState.pausedUntil <= Date.now()) {
          clearInterval(pauseCountdownTimer);
          pauseCountdownTimer = null;
          return;
        }
        const rem = fmtCountdown(appState.pausedUntil - Date.now());
        const pill = $('pillPauseCountdown');
        if (pill) pill.textContent = `Tạm dừng • còn ${rem}`;
        if (tbTxt) tbTxt.textContent = `Tạm dừng (còn ${rem})`;
        subEl.textContent = `Tạm dừng (${rem})`;
      }, 1000);
    }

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

    // IP Change Banner
    const showIpBanner = Boolean(ipChangeAlert && ipChangeAlert.newIp);
    $('bannerIpChanged').classList.toggle('hidden', !showIpBanner);
    if (showIpBanner) {
      $('bannerIpChangedText').textContent = `IP LAN đã đổi từ ${ipChangeAlert.oldIp} → ${ipChangeAlert.newIp}. Hãy cập nhật DNS trên điện thoại hoặc đặt cố định IP (DHCP Reservation) trong router.`;
    }

    // Phishing Alert Banner
    const latestPhish = Array.isArray(securityAlerts) && securityAlerts.length > 0 ? securityAlerts[0] : null;
    $('bannerPhishing').classList.toggle('hidden', !latestPhish);
    if (latestPhish) {
      $('bannerPhishingText').textContent = `${latestPhish.deviceName} vừa cố mở "${latestPhish.domain}" lúc ${fmtTime(latestPhish.timestamp)} — đã tự động chặn an toàn.`;
    }

    // Dashboard Hero Cards
    $('toggleProtection').checked = Boolean(config.protectionEnabled) && !isTimedPaused;
    $('toggleWifiShare').checked = Boolean(config.wifiShareEnabled);
    $('toggleWifiSharePage').checked = Boolean(config.wifiShareEnabled);

    $('heroProtectionCard').classList.toggle('active-emerald', protectionOn);
    $('heroShieldIcon').classList.toggle('off', !protectionOn);
    $('heroProtectionDesc').textContent = isTimedPaused
      ? `Đang tạm dừng có hẹn giờ — sẽ tự động bật lại sau ${fmtCountdown(pausedUntil - Date.now())}`
      : protectionOn
        ? 'Đang chủ động lọc tên miền quảng cáo & trình theo dõi'
        : 'Bộ lọc quảng cáo đang tạm dừng';

    $('pillPauseCountdown').classList.toggle('hidden', !isTimedPaused);
    if (isTimedPaused) {
      $('pillPauseCountdown').textContent = `Tạm dừng • còn ${fmtCountdown(pausedUntil - Date.now())}`;
    }
    $('pauseQuickBar').classList.toggle('hidden', !protectionOn);
    $('btnResumePause').classList.toggle('hidden', !isTimedPaused);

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

    // Focus Mode Bar + KPIs + Chart + Top Blocked + Cache summary
    renderFocusBar(focusUntil);
    renderDashboardStats(dashboard);

    const devices = dashboard.devices || [];

    // Wi-Fi View
    renderWifiView(state);

    // Device filter select in Query Log
    updateDeviceDropdown(devices);

    // Filters View
    renderFiltersView(state);

    // Services & Family Controls View
    renderServicesView(state);

    // Telegram Remote Control View
    if (state.telegram) {
      renderTelegramView(state.telegram, config.telegram || {});
    }

    // Settings View (only sync when user isn't editing text fields)
    if (!settingsDirty) {
      renderSettingsView(state);
    }
    if (state.updater) {
      renderUpdaterState(state.updater);
    }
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

  function drawTrafficChart(dashboardOrTimeline) {
    const canvas = $('trafficChart');
    if (!canvas) return;
    const rect = canvas.parentElement.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;

    const dash = Array.isArray(dashboardOrTimeline)
      ? { timeline: dashboardOrTimeline, daily7: [], daily30: [] }
      : (dashboardOrTimeline || (appState && appState.dashboard) || {});

    let series = dash.timeline || [];
    const titleEl = $('chartTitle');
    const subEl = $('chartSubtitle');

    if (chartRange === '7d') {
      series = dash.daily7 || [];
      const sumBlocked = series.reduce((acc, d) => acc + (d.blocked || 0), 0);
      const sumTotal = series.reduce((acc, d) => acc + (d.total || 0), 0);
      const sumSaved = series.reduce((acc, d) => acc + (d.savedBytes || 0), 0);
      if (titleEl) titleEl.textContent = 'Lưu lượng DNS (7 ngày)';
      if (subEl) subEl.textContent = `${fmtNum(sumTotal)} truy vấn • ${fmtNum(sumBlocked)} chặn (~${fmtDataSize(sumSaved)})`;
    } else if (chartRange === '30d') {
      series = dash.daily30 || [];
      const sumBlocked = series.reduce((acc, d) => acc + (d.blocked || 0), 0);
      const sumTotal = series.reduce((acc, d) => acc + (d.total || 0), 0);
      const sumSaved = series.reduce((acc, d) => acc + (d.savedBytes || 0), 0);
      if (titleEl) titleEl.textContent = 'Lưu lượng DNS (30 ngày)';
      if (subEl) subEl.textContent = `${fmtNum(sumTotal)} truy vấn • ${fmtNum(sumBlocked)} chặn (~${fmtDataSize(sumSaved)})`;
    } else {
      if (titleEl) titleEl.textContent = 'Lưu lượng DNS (20 phút)';
      if (subEl) subEl.textContent = 'Cập nhật tự động theo từng phút';
    }

    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext('2d');
    ctx.scale(dpr, dpr);

    const W = rect.width;
    const H = rect.height;
    const padL = 40;
    const padR = 12;
    const padT = 14;
    const padB = 26;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    ctx.clearRect(0, 0, W, H);

    const maxVal = Math.max(5, ...series.map((b) => (b.allowed || 0) + (b.blocked || 0)));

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
      const labelStr = val >= 1000 ? `${(val / 1000).toFixed(val >= 10000 ? 0 : 1)}k` : String(val);
      ctx.fillText(labelStr, padL - 6, y + 4);
    }

    if (!series.length) return;
    const slotW = plotW / series.length;
    const maxBarW = chartRange === '7d' ? 36 : chartRange === '30d' ? 14 : 20;
    const barW = Math.max(5, Math.min(maxBarW, slotW * 0.58));
    const labelStep = chartRange === '7d' ? 1 : chartRange === '30d' ? 5 : 4;

    series.forEach((bucket, idx) => {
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

      // X-axis labels
      if (idx % labelStep === 0 || idx === series.length - 1) {
        let label = bucket.label || '';
        if (!label && bucket.ts) {
          const d = new Date(bucket.ts);
          label = `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
        }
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

    const svcNameMap = new Map((state.serviceCatalog || []).map((s) => [s.id, s.name]));

    tbody.innerHTML = devices
      .map((d) => {
        const rate = d.totalQueries > 0 ? ((d.blockedQueries / d.totalQueries) * 100).toFixed(1) : '0.0';
        const badge = d.bypassed
          ? '<span class="pill pill-warn">Tạm bỏ qua lọc</span>'
          : d.scheduleActive && d.rule && d.rule.schedule && d.rule.schedule.mode === 'block_all'
            ? '<span class="pill pill-danger">Đang khóa (Lịch)</span>'
            : d.active
              ? '<span class="pill pill-ok">Đang bảo vệ</span>'
              : '<span class="pill pill-muted">Chờ kết nối</span>';

        const vendorSub = !d.isLocal && (d.vendor || d.mac)
          ? `<div class="device-sub">
               ${d.vendor ? `<span class="vendor-badge">${escapeHtml(d.vendor)}</span>` : ''}
               ${d.mac ? `<span class="mono small muted">${escapeHtml(d.mac)}</span>` : ''}
             </div>`
          : '';

        const ruleTags = [];
        if (d.rule) {
          if (d.rule.blockedServices && d.rule.blockedServices.length > 0) {
            for (const sid of d.rule.blockedServices.slice(0, 3)) {
              ruleTags.push(`<span class="pill pill-danger">${escapeHtml(svcNameMap.get(sid) || sid)}</span>`);
            }
            if (d.rule.blockedServices.length > 3) {
              ruleTags.push(`<span class="pill pill-muted">+${d.rule.blockedServices.length - 3}</span>`);
            }
          }
          if (d.rule.safeSearch) ruleTags.push('<span class="pill pill-cyan">SafeSearch</span>');
          if (d.rule.schedule && d.rule.schedule.enabled) {
            const label = d.rule.schedule.mode === 'block_all' ? 'Khóa mạng' : 'Lịch';
            ruleTags.push(`<span class="pill ${d.scheduleActive ? 'pill-warn' : 'pill-muted'}">${label} ${escapeHtml(d.rule.schedule.start)}–${escapeHtml(d.rule.schedule.end)}</span>`);
          }
        }
        const ruleHtml = ruleTags.length ? `<div class="rule-mini-pills">${ruleTags.join('')}</div>` : '';

        const actions = d.isLocal
          ? `<button class="btn btn-secondary btn-xs" data-act="rule-dev" data-ip="${escapeHtml(d.ip)}">Quy tắc &amp; Lịch</button>`
          : `<button class="btn btn-secondary btn-xs" data-act="rule-dev" data-ip="${escapeHtml(d.ip)}">Quy tắc &amp; Lịch</button>
             <button class="btn btn-ghost btn-xs" data-act="rename-dev" data-ip="${escapeHtml(d.ip)}" data-name="${escapeHtml(d.name)}">Đổi tên</button>
             <button class="btn ${d.bypassed ? 'btn-primary' : 'btn-ghost'} btn-xs" data-act="bypass-dev" data-ip="${escapeHtml(d.ip)}" data-bypass="${d.bypassed ? '0' : '1'}">${d.bypassed ? 'Bật lọc' : 'Bỏ qua'}</button>
             <button class="btn btn-danger-ghost btn-xs" data-act="remove-dev" data-ip="${escapeHtml(d.ip)}" data-name="${escapeHtml(d.name)}" title="Xóa thiết bị khỏi danh sách">Xóa</button>`;
        return `
          <tr>
            <td>
              <strong>${escapeHtml(d.name)}</strong>
              ${vendorSub}
              ${ruleHtml}
            </td>
            <td class="mono tabular">${escapeHtml(d.ip)}</td>
            <td class="tabular">${fmtNum(d.totalQueries)}</td>
            <td class="tabular" style="color:var(--danger-text);font-weight:600">${fmtNum(d.blockedQueries)}</td>
            <td class="tabular">${rate}%</td>
            <td>${badge}</td>
            <td class="text-right" style="white-space:nowrap">${actions}</td>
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
      phishing: 'Cảnh báo lừa đảo / Mã độc',
      'cname-cloak': 'Ngụy trang CNAME',
      'canary-guard': 'Chống vượt DNS (Canary)',
      'focus-mode': 'Chế độ Tập trung',
      rewrite: 'Ánh xạ nội bộ',
      safesearch: 'Tìm kiếm an toàn (SafeSearch)',
      'schedule-bedtime': 'Đang trong lịch khóa mạng',
      'self-test': 'Kiểm tra điện thoại',
      'local-probe': 'Kiểm tra kết nối cục bộ',
      cache: 'Bộ nhớ đệm',
      'cache-optimistic': 'Cache tối ưu (< 1 ms)',
      'cache-negative': 'Cache NXDOMAIN',
      'device-bypass': 'Thiết bị bỏ qua',
      paused: 'Đang tạm dừng',
      clean: 'Hợp lệ',
    };
    const svcNameMap = new Map(((appState && appState.serviceCatalog) || []).map((s) => [s.id, s.name]));

    tbody.innerHTML = queryLogs
      .map((row) => {
        let badge = '<span class="pill pill-ok">Cho phép</span>';
        if (row.reason === 'phishing') badge = '<span class="pill pill-danger">⚠️ Lừa đảo</span>';
        else if (row.reason === 'cname-cloak') badge = '<span class="pill pill-danger">CNAME Cloak</span>';
        else if (row.reason === 'canary-guard') badge = '<span class="pill pill-warn">Canary Guard</span>';
        else if (row.reason === 'focus-mode') badge = '<span class="pill pill-violet">Tập trung</span>';
        else if (row.reason === 'schedule-bedtime') badge = '<span class="pill pill-warn">Lịch khóa</span>';
        else if (row.status === 'rewrite') badge = '<span class="pill pill-cyan">Nội bộ</span>';
        else if (row.status === 'safesearch') badge = '<span class="pill pill-cyan">SafeSearch</span>';
        else if (row.status === 'blocked') badge = '<span class="pill pill-danger">Đã chặn</span>';
        else if (row.status === 'cached') badge = row.reason === 'cache-optimistic'
          ? '<span class="pill pill-cyan">Cache tối ưu</span>'
          : '<span class="pill pill-cyan">Cache</span>';
        else if (row.status === 'bypassed') badge = '<span class="pill pill-warn">Bỏ qua</span>';
        else if (row.status === 'error') badge = '<span class="pill pill-warn">Lỗi DNS</span>';

        let reasonText = reasonMap[row.reason] || row.reason || '';
        if (row.reason && row.reason.startsWith('service:')) {
          const sid = row.reason.slice(8);
          reasonText = `Dịch vụ: ${svcNameMap.get(sid) || sid}`;
        }
        const ruleHint = row.matchedRule && row.matchedRule !== row.domain
          ? `${reasonText} (${row.matchedRule})`
          : reasonText;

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

    // Local Custom DNS Rewrites
    const rewrites = config.dnsRewrites || [];
    const rwCount = $('rewritesCount');
    if (rwCount) rwCount.textContent = `${rewrites.length} ánh xạ`;
    const rwList = $('dnsRewritesList');
    if (rwList) {
      rwList.innerHTML = rewrites.length
        ? rewrites
            .map(
              (r) => `
              <div class="source-item">
                <div class="source-info">
                  <div class="source-title">
                    <span class="mono">${escapeHtml(r.domain)}</span>
                    <span class="muted">→</span>
                    <span class="pill pill-cyan mono tabular">${escapeHtml(r.ip)}</span>
                  </div>
                  <div class="source-desc">${r.enabled !== false ? 'Đang hoạt động cho máy tính và toàn bộ thiết bị Wi-Fi' : 'Đang tạm tắt'}</div>
                </div>
                <div class="source-controls">
                  <button class="btn btn-danger-ghost btn-xs" data-act="remove-rewrite" data-id="${escapeHtml(r.id)}">Xóa</button>
                  <label class="switch">
                    <input type="checkbox" data-act="toggle-rewrite" data-id="${escapeHtml(r.id)}" ${r.enabled !== false ? 'checked' : ''}>
                    <span class="slider"></span>
                  </label>
                </div>
              </div>`
            )
            .join('')
        : '<div class="empty-state" style="padding: 24px 12px;">Chưa có ánh xạ tên miền nội bộ nào (vd: <code>router.home</code> → <code>192.168.1.1</code>).</div>';
    }
  }

  // ---- Services & Family Controls View ----
  function renderServicesView(state) {
    const cfg = state.config || {};
    const catalog = state.serviceCatalog || [];
    const globalActive = new Set(cfg.globalBlockedServices || []);

    $('chkGlobalSafeSearch').checked = Boolean(cfg.safeSearchEnabled);
    $('chkPhishingAlerts').checked = cfg.phishingAlertsEnabled !== false;

    const navPill = $('navServicesPill');
    const activeCount = globalActive.size + (cfg.safeSearchEnabled ? 1 : 0);
    if (navPill) {
      navPill.textContent = String(activeCount);
      navPill.classList.toggle('hidden', activeCount === 0);
      navPill.classList.toggle('on', activeCount > 0);
    }
    $('globalServiceCountPill').textContent = `${globalActive.size} dịch vụ đang bật`;

    const catTagMap = {
      security: '<span class="pill pill-danger">Bảo mật</span>',
      ads: '<span class="pill pill-cyan">Smart TV</span>',
      family: '<span class="pill pill-warn">Gia đình</span>',
      social: '<span class="pill pill-muted">Mạng xã hội</span>',
      entertainment: '<span class="pill pill-muted">Giải trí</span>',
    };

    $('serviceCardsGrid').innerHTML = catalog
      .map((svc) => {
        const on = globalActive.has(svc.id);
        const activeClass = on ? (svc.category === 'security' ? 'active-security' : 'active') : '';
        return `
          <div class="service-card ${activeClass}">
            <div class="service-card-body">
              <div class="service-card-title">
                <span>${escapeHtml(svc.name)}</span>
                ${catTagMap[svc.category] || ''}
              </div>
              <div class="service-card-desc">${escapeHtml(svc.description)}</div>
            </div>
            <label class="switch">
              <input type="checkbox" data-act="toggle-service" data-id="${escapeHtml(svc.id)}" ${on ? 'checked' : ''}>
              <span class="slider"></span>
            </label>
          </div>`;
      })
      .join('');

    // Per-device rules list
    const devices = (state.dashboard && state.dashboard.devices) || [];
    const svcNameMap = new Map(catalog.map((s) => [s.id, s.name]));
    const rulesEl = $('deviceRulesList');

    if (!devices.length) {
      rulesEl.innerHTML = '<div class="empty-state">Chưa ghi nhận thiết bị nào trong mạng.</div>';
      return;
    }

    rulesEl.innerHTML = devices
      .map((d) => {
        const rule = d.rule;
        const summaryParts = [];
        if (rule && rule.blockedServices && rule.blockedServices.length > 0) {
          summaryParts.push(`Chặn: ${rule.blockedServices.map((id) => svcNameMap.get(id) || id).join(', ')}`);
        }
        if (rule && rule.safeSearch) summaryParts.push('SafeSearch bật');
        if (rule && rule.schedule && rule.schedule.enabled) {
          const modeLabel = rule.schedule.mode === 'block_all' ? 'Khóa toàn bộ mạng' : 'Chặn dịch vụ đã chọn';
          summaryParts.push(`Lịch ${rule.schedule.start}–${rule.schedule.end} (${modeLabel})`);
        }
        const summary = summaryParts.length > 0
          ? summaryParts.join(' • ')
          : 'Đang dùng quy tắc chung của toàn mạng (chưa có quy tắc riêng).';

        return `
          <div class="source-item">
            <div class="source-info">
              <div class="source-title">
                <span>${escapeHtml(d.name)}</span>
                <span class="pill pill-muted mono">${escapeHtml(d.ip)}</span>
                ${d.vendor ? `<span class="vendor-badge">${escapeHtml(d.vendor)}</span>` : ''}
                ${d.scheduleActive ? '<span class="pill pill-warn">Đang trong giờ lịch</span>' : ''}
              </div>
              <div class="source-desc">${escapeHtml(summary)}</div>
            </div>
            <div class="source-controls">
              <button class="btn btn-secondary btn-xs" data-act="rule-dev" data-ip="${escapeHtml(d.ip)}">Cấu hình quy tắc</button>
              ${d.isLocal ? '' : `<button class="btn btn-danger-ghost btn-xs" data-act="remove-dev" data-ip="${escapeHtml(d.ip)}" data-name="${escapeHtml(d.name)}">Xóa</button>`}
            </div>
          </div>`;
      })
      .join('');
  }

  function openDeviceRuleModal(ip) {
    if (!appState) return;
    editingRuleIp = ip;
    const devices = (appState.dashboard && appState.dashboard.devices) || [];
    const dev = devices.find((d) => d.ip === ip);
    const rule = (appState.config.deviceRules && appState.config.deviceRules[ip]) || {
      blockedServices: [],
      safeSearch: false,
      schedule: { enabled: false, start: '22:00', end: '06:00', days: [0, 1, 2, 3, 4, 5, 6], mode: 'services' },
    };

    $('devRuleModalTitle').textContent = `Quy tắc & Lịch: ${dev ? dev.name : ip}`;
    $('devRuleModalSub').textContent = `IP: ${ip}${dev && dev.vendor ? ` • Hãng: ${dev.vendor}` : ''}`;

    const selectedSet = new Set(rule.blockedServices || []);
    const catalog = appState.serviceCatalog || [];
    $('devRuleServiceChips').innerHTML = catalog
      .map((svc) => `
        <button type="button" class="svc-pick-btn ${selectedSet.has(svc.id) ? 'selected' : ''}" data-svc-id="${escapeHtml(svc.id)}">
          ${escapeHtml(svc.name)}
        </button>`)
      .join('');

    $('chkDevSafeSearch').checked = Boolean(rule.safeSearch);
    const sched = rule.schedule || { enabled: false, start: '22:00', end: '06:00', days: [0, 1, 2, 3, 4, 5, 6], mode: 'services' };
    $('chkDevScheduleEnabled').checked = Boolean(sched.enabled);
    $('inpDevSchedStart').value = sched.start || '22:00';
    $('inpDevSchedEnd').value = sched.end || '06:00';
    $('selDevSchedMode').value = sched.mode === 'block_all' ? 'block_all' : 'services';

    const activeDays = new Set(Array.isArray(sched.days) && sched.days.length ? sched.days.map(Number) : [0, 1, 2, 3, 4, 5, 6]);
    document.querySelectorAll('#devSchedDays .day-pill').forEach((btn) => {
      btn.classList.toggle('active', activeDays.has(Number(btn.dataset.day)));
    });
    $('devScheduleFields').classList.toggle('disabled', !sched.enabled);
    $('deviceRuleModal').classList.remove('hidden');
  }

  // ---- Telegram Remote Control View ----
  function renderTelegramView(tg, tgCfg = {}) {
    if (!tg) return;
    const isRunning = Boolean(tg.enabled && tg.running);
    const isConnected = Boolean(tg.connected);

    const navPill = $('navTelegramPill');
    if (navPill) {
      navPill.textContent = isConnected ? 'Bật' : isRunning ? 'Kết nối' : 'Tắt';
      navPill.classList.toggle('on', isConnected || isRunning);
    }

    $('toggleTelegramBot').checked = Boolean(tg.enabled);
    $('tgHeroCard').classList.toggle('active-cyan', isConnected);
    $('tgHeroIcon').classList.toggle('off', !isConnected);

    if (isConnected && tg.botInfo) {
      $('tgHeroTitle').textContent = `Bot @${tg.botInfo.username || tg.botInfo.first_name} đang hoạt động`;
      $('tgHeroDesc').textContent = 'Đang lắng nghe lệnh điều khiển từ xa an toàn qua Telegram Long Polling.';
    } else if (tg.lastError) {
      $('tgHeroTitle').textContent = 'Không thể kết nối Telegram Bot';
      $('tgHeroDesc').textContent = tg.lastError;
    } else if (isRunning) {
      $('tgHeroTitle').textContent = 'Đang kết nối tới Telegram...';
      $('tgHeroDesc').textContent = 'Đang xác thực Bot Token với máy chủ Telegram.';
    } else {
      $('tgHeroTitle').textContent = 'Bot Telegram đang tắt';
      $('tgHeroDesc').textContent = 'Nhập Bot Token bên dưới và bật công tắc để điều khiển NetShield từ xa trên điện thoại.';
    }

    const connPill = $('tgConnPill');
    connPill.textContent = isConnected ? 'Đã kết nối ✓' : tg.lastError ? 'Lỗi kết nối' : 'Chưa kết nối';
    connPill.className = `pill ${isConnected ? 'pill-ok' : tg.lastError ? 'pill-danger' : 'pill-muted'}`;

    const users = tg.allowedUsers || [];
    $('tgUsersCountPill').textContent = `${users.length} tài khoản được phép`;

    if (!telegramTokenDirty && tgCfg && typeof tgCfg.botToken === 'string') {
      $('inpTgToken').value = tgCfg.botToken;
    }

    $('chkTgNotifyPhish').checked = tg.notifyPhishing !== false;
    $('chkTgNotifyIp').checked = tg.notifyIpChange !== false;
    $('chkTgNotifyNewDev').checked = Boolean(tg.notifyNewDevice);
    if ($('chkTgDailyDigest')) $('chkTgDailyDigest').checked = Boolean(tg.dailyDigestEnabled);
    if (!tgDigestTimeDirty && $('inpTgDigestTime')) {
      $('inpTgDigestTime').value = tg.dailyDigestTime || '21:00';
    }

    // Pairing code countdown
    const pairBox = $('tgPairCodeBox');
    if (pairCountdownTimer) {
      clearInterval(pairCountdownTimer);
      pairCountdownTimer = null;
    }
    if (tg.pairingCode && tg.pairingCode.expiresAt > Date.now()) {
      pairBox.classList.remove('hidden');
      $('tgPairCmdText').textContent = `/pair ${tg.pairingCode.code}`;
      const updatePairTimer = () => {
        const rem = tg.pairingCode.expiresAt - Date.now();
        if (rem <= 0) {
          pairBox.classList.add('hidden');
          clearInterval(pairCountdownTimer);
          pairCountdownTimer = null;
          return;
        }
        $('tgPairTimer').textContent = fmtCountdown(rem);
      };
      updatePairTimer();
      pairCountdownTimer = setInterval(updatePairTimer, 1000);
    } else {
      pairBox.classList.add('hidden');
    }

    // Allowed users list
    const usersEl = $('tgAllowedUsersList');
    if (!users.length) {
      usersEl.innerHTML = '<div class="empty-state" style="padding:18px 10px;">Chưa có tài khoản Telegram nào được cấp quyền. Nhấn <strong>Tạo mã ghép nối</strong> để kết nối nhanh.</div>';
    } else {
      usersEl.innerHTML = users
        .map(
          (u) => `
          <div class="source-item" style="padding:10px 12px;">
            <div class="source-info">
              <div class="source-title">
                <span>${escapeHtml(u.name || 'Người dùng')}</span>
                ${u.username ? `<span class="pill pill-cyan">@${escapeHtml(u.username)}</span>` : ''}
              </div>
              <div class="source-meta">
                <span class="mono">Chat ID: ${escapeHtml(u.chatId)}</span>
              </div>
            </div>
            <div class="source-controls">
              <button class="btn btn-danger-ghost btn-xs" data-act="tg-del-user" data-chat-id="${escapeHtml(u.chatId)}">Gỡ quyền</button>
            </div>
          </div>`
        )
        .join('');
    }

    // Activity Log
    const logBody = $('tgActivityLogBody');
    const logs = tg.activityLog || [];
    if (!logs.length) {
      logBody.innerHTML = '<tr><td colspan="4" class="empty-cell">Chưa có hoạt động Telegram nào.</td></tr>';
    } else {
      logBody.innerHTML = logs
        .map(
          (row) => `
          <tr>
            <td class="mono small muted">${fmtTime(row.timestamp)}</td>
            <td class="small">${escapeHtml(row.from || 'Hệ thống')}${row.chatId ? ` <span class="muted mono">(${escapeHtml(row.chatId)})</span>` : ''}</td>
            <td class="mono small">${escapeHtml(row.command)}</td>
            <td><span class="pill ${row.ok ? 'pill-ok' : 'pill-danger'}">${escapeHtml(row.result)}</span></td>
          </tr>`
        )
        .join('');
    }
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
    if ($('chkCnameCloak')) $('chkCnameCloak').checked = cfg.cnameCloakingEnabled !== false;
    if ($('chkCanaryGuard')) $('chkCanaryGuard').checked = cfg.blockCanaryDomains !== false;
    if ($('chkOptimisticCache')) $('chkOptimisticCache').checked = cfg.optimisticCacheEnabled !== false;
    $('chkAutoStartWin').checked = Boolean(state.autoStartEnabled);
    $('chkMinimizeTray').checked = Boolean(cfg.minimizeToTrayOnClose);
    $('chkSidebarCollapsed').checked = Boolean(cfg.sidebarCollapsed);
    $('chkAutoUpdate').checked = Boolean(cfg.autoUpdateLists);
    $('chkAutoAppUpdate').checked = cfg.autoCheckAppUpdates !== false;
    $('inpGithubToken').value = cfg.githubToken || '';
    $('inpDnsPort').value = cfg.dnsPort || 53;
    $('inpSetupPort').value = cfg.setupServerPort || 8530;
  }

  function renderDiagnosticsResult(result) {
    lastDiagnostics = result;
    const body = $('diagnosticsBody');
    const useBtn = $('btnUseFastestDns');
    if (!body || !result) return;

    const checksHtml = (result.checks || [])
      .map(
        (c) => `
        <div class="diag-check-item ${c.ok ? 'ok' : 'warn'}">
          <div class="diag-check-meta">
            <strong>${escapeHtml(c.label)}</strong>
            <span class="muted small">${escapeHtml(c.detail)}</span>
          </div>
          <span class="pill ${c.ok ? 'pill-ok' : 'pill-warn'}">${c.ok ? 'Tốt ✓' : 'Cần chú ý'}</span>
        </div>`
      )
      .join('');

    const upstreams = result.upstreams || [];
    const maxMs = Math.max(30, ...upstreams.filter((u) => u.ok).map((u) => u.latencyMs || 0));
    const fastestId = result.fastestUpstream ? result.fastestUpstream.id : null;

    const benchHtml = upstreams
      .map((u) => {
        const isFastest = u.ok && u.id === fastestId;
        const pct = u.ok ? Math.max(8, Math.round((u.latencyMs / maxMs) * 100)) : 100;
        const fillCls = !u.ok ? 'failed' : isFastest ? 'fastest' : '';
        return `
          <div class="diag-bench-row">
            <div class="diag-bench-name">
              <strong>${escapeHtml(u.name)}</strong>
              ${isFastest ? '<span class="pill pill-ok">Nhanh nhất</span>' : ''}
            </div>
            <div class="diag-bar-track"><div class="diag-bar-fill ${fillCls}" style="width:${pct}%"></div></div>
            <div class="diag-latency mono tabular ${u.ok ? '' : 'muted'}">${u.ok ? `${u.latencyMs} ms` : 'Lỗi'}</div>
          </div>`;
      })
      .join('');

    body.innerHTML = `
      <div class="diag-checks-grid">${checksHtml}</div>
      <div>
        <div class="form-label" style="margin-bottom: 8px;">So sánh độ trễ DNS thượng nguồn (UDP)</div>
        <div class="diag-bench-list">${benchHtml}</div>
      </div>`;

    if (useBtn) {
      if (result.fastestUpstream) {
        useBtn.textContent = `Dùng ${result.fastestUpstream.name} (${result.fastestUpstream.latencyMs} ms)`;
        useBtn.classList.remove('hidden');
      } else {
        useBtn.classList.add('hidden');
      }
    }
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
    const btnOpenFolder = $('btnOpenUpdateFolder');
    const btnInstall = $('btnInstallUpdate');
    const progWrap = $('updateProgressWrap');
    const notesBox = $('updateNotesBox');
    const navDot = $('navUpdateDot');

    archPill.textContent = u.archLabel || 'win64';

    const hasNew = u.status === 'available' || u.status === 'downloading' || u.status === 'downloaded';
    if (navDot) navDot.classList.toggle('hidden', !hasNew);
    const subDot = $('settingsUpdateDot');
    if (subDot) subDot.classList.toggle('hidden', !hasNew);

    btnCheck.disabled = u.status === 'checking' || u.status === 'downloading';
    btnCheck.textContent = u.status === 'checking' ? 'Đang kiểm tra...' : 'Kiểm tra cập nhật';
    btnDownload.classList.toggle('hidden', u.status !== 'available');
    btnCancel.classList.toggle('hidden', u.status !== 'downloading');
    if (btnOpenFolder) btnOpenFolder.classList.toggle('hidden', u.status !== 'downloaded');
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

    // Collapsible Sidebar toggle (Titlebar button + Settings switch)
    const toggleSidebarCollapse = async (nextCollapsed) => {
      applySidebarUi(nextCollapsed);
      await api.updateSettings({ sidebarCollapsed: nextCollapsed });
    };
    $('btnToggleSidebar').addEventListener('click', () => toggleSidebarCollapse(!sidebarCollapsed));
    $('chkSidebarCollapsed').addEventListener('change', (e) => toggleSidebarCollapse(e.target.checked));

    // Settings grouped sub-tabs
    document.querySelectorAll('#settingsSubnav .settings-tab').forEach((btn) => {
      btn.addEventListener('click', () => switchSettingsTab(btn.dataset.stab));
    });

    // Grouped sub-tabs for Filters, Services, and Telegram views
    ['view-filters', 'view-services', 'view-telegram'].forEach((viewId) => {
      const section = $(viewId);
      if (!section) return;
      section.querySelectorAll('.subnav .subnav-tab').forEach((btn) => {
        btn.addEventListener('click', () => {
          const target = btn.dataset.subtab;
          section.querySelectorAll('.subnav .subnav-tab').forEach((b) => {
            b.classList.toggle('active', b === btn);
          });
          section.querySelectorAll('.subnav-panel').forEach((p) => {
            p.classList.toggle('active', p.dataset.subpanel === target);
          });
        });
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

    // Core protection, timed pause & Wi-Fi sharing switches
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

    document.querySelectorAll('[data-pause-min]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const mins = Number(btn.dataset.pauseMin) || 5;
        const s = await api.pauseProtectionFor(mins);
        renderAll(s);
        showToast(`Đã tạm dừng lọc quảng cáo trong ${mins} phút.`);
      });
    });

    $('btnResumePause').addEventListener('click', async () => {
      const s = await api.resumeTimedPause();
      renderAll(s);
      showToast('Đã bật lại bảo vệ DNS ngay lập tức.');
    });

    // Focus Mode (Pomodoro 1-click)
    document.querySelectorAll('[data-focus-min]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const mins = Number(btn.dataset.focusMin) || 60;
        const s = await api.startFocusMode(mins);
        renderAll(s);
        showToast(`🎯 Đã bật Chế độ Tập trung trong ${mins} phút!`);
      });
    });
    $('btnStopFocus').addEventListener('click', async () => {
      const s = await api.stopFocusMode();
      renderAll(s);
      showToast('Đã tắt Chế độ Tập trung.');
    });

    // Chart Range Selector (20 phút / 7 ngày / 30 ngày)
    $('chartRangeTabs').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-range]');
      if (!btn) return;
      chartRange = btn.dataset.range || 'live';
      document.querySelectorAll('#chartRangeTabs .seg-tab').forEach((b) => {
        b.classList.toggle('active', b === btn);
      });
      if (appState && appState.dashboard) {
        drawTrafficChart(appState.dashboard);
      }
    });

    $('btnCopyNewIp').addEventListener('click', async () => {
      const newIp = appState && appState.ipChangeAlert && appState.ipChangeAlert.newIp;
      if (!newIp) return;
      await api.copyText(newIp);
      showToast(`Đã sao chép IP mới: ${newIp}`);
    });
    $('btnDismissIpAlert').addEventListener('click', () => api.dismissIpAlert());
    $('btnDismissPhishing').addEventListener('click', () => api.clearSecurityAlerts());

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

    // Phone & Smart TV OS Guide Tabs
    document.querySelectorAll('#view-wifi .seg-tab[data-os]').forEach((tab) => {
      tab.addEventListener('click', () => {
        document.querySelectorAll('#view-wifi .seg-tab[data-os]').forEach((t) => t.classList.remove('active'));
        tab.classList.add('active');
        $('osGuideIos').classList.toggle('hidden', tab.dataset.os !== 'ios');
        $('osGuideAndroid').classList.toggle('hidden', tab.dataset.os !== 'android');
        $('osGuideTv').classList.toggle('hidden', tab.dataset.os !== 'tv');
      });
    });

    // Devices Table delegated actions
    $('devicesTableBody').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-act]');
      if (!btn) return;
      const act = btn.dataset.act;
      const ip = btn.dataset.ip;
      if (act === 'rule-dev') {
        openDeviceRuleModal(ip);
      } else if (act === 'rename-dev') {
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
      } else if (act === 'remove-dev') {
        const name = btn.dataset.name || ip;
        if (!window.confirm(`Bạn có chắc muốn xóa thiết bị "${name}" (${ip}) khỏi danh sách cùng toàn bộ quy tắc riêng của nó?`)) {
          return;
        }
        try {
          await api.removeDevice(ip);
          showToast(`Đã xóa thiết bị "${name}" khỏi danh sách.`);
        } catch (err) {
          showToast(err.message, 'err');
        }
      }
    });

    // Services & Family Controls events
    $('btnGoWifiDevices').addEventListener('click', () => switchView('wifi'));
    $('chkGlobalSafeSearch').addEventListener('change', async (e) => {
      await api.setSafeSearch(e.target.checked);
      showToast(e.target.checked ? 'Đã bật Tìm kiếm an toàn (SafeSearch) toàn mạng.' : 'Đã tắt SafeSearch toàn mạng.');
    });
    $('chkPhishingAlerts').addEventListener('change', async (e) => {
      await api.updateSettings({ phishingAlertsEnabled: e.target.checked });
      showToast(e.target.checked ? 'Đã bật cảnh báo nổi khi chặn lừa đảo.' : 'Đã tắt cảnh báo nổi lừa đảo.');
    });
    $('serviceCardsGrid').addEventListener('change', async (e) => {
      const inp = e.target.closest('input[data-act="toggle-service"]');
      if (!inp) return;
      await api.toggleService(inp.dataset.id, inp.checked);
      showToast(inp.checked ? 'Đã bật chặn dịch vụ.' : 'Đã tắt chặn dịch vụ.');
    });
    $('deviceRulesList').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-act]');
      if (!btn) return;
      if (btn.dataset.act === 'rule-dev') {
        openDeviceRuleModal(btn.dataset.ip);
      } else if (btn.dataset.act === 'remove-dev') {
        const ip = btn.dataset.ip;
        const name = btn.dataset.name || ip;
        if (!window.confirm(`Bạn có chắc muốn xóa thiết bị "${name}" (${ip}) khỏi danh sách cùng toàn bộ quy tắc riêng của nó?`)) {
          return;
        }
        try {
          await api.removeDevice(ip);
          showToast(`Đã xóa thiết bị "${name}" khỏi danh sách.`);
        } catch (err) {
          showToast(err.message, 'err');
        }
      }
    });

    // Device Rule & Schedule Modal events
    $('devRuleServiceChips').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-svc-id]');
      if (btn) btn.classList.toggle('selected');
    });
    $('chkDevScheduleEnabled').addEventListener('change', (e) => {
      $('devScheduleFields').classList.toggle('disabled', !e.target.checked);
    });
    $('devSchedDays').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-day]');
      if (btn) btn.classList.toggle('active');
    });
    $('btnDevRuleCancel').addEventListener('click', () => {
      $('deviceRuleModal').classList.add('hidden');
      editingRuleIp = null;
    });
    $('btnDevRuleClear').addEventListener('click', async () => {
      if (!editingRuleIp) return;
      await api.updateDeviceRule(editingRuleIp, null);
      $('deviceRuleModal').classList.add('hidden');
      editingRuleIp = null;
      showToast('Đã xóa quy tắc riêng của thiết bị.');
    });
    $('btnDevRuleSave').addEventListener('click', async () => {
      if (!editingRuleIp) return;
      const blockedServices = [...document.querySelectorAll('#devRuleServiceChips .svc-pick-btn.selected')]
        .map((b) => b.dataset.svcId);
      const days = [...document.querySelectorAll('#devSchedDays .day-pill.active')]
        .map((b) => Number(b.dataset.day));

      const rule = {
        blockedServices,
        safeSearch: $('chkDevSafeSearch').checked,
        schedule: {
          enabled: $('chkDevScheduleEnabled').checked,
          start: $('inpDevSchedStart').value || '22:00',
          end: $('inpDevSchedEnd').value || '06:00',
          mode: $('selDevSchedMode').value || 'services',
          days: days.length ? days : [0, 1, 2, 3, 4, 5, 6],
        },
      };
      await api.updateDeviceRule(editingRuleIp, rule);
      $('deviceRuleModal').classList.add('hidden');
      editingRuleIp = null;
      showToast('Đã lưu quy tắc & lịch chặn cho thiết bị!');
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

    // Local Custom DNS Rewrites
    const addRewrite = async () => {
      const domInp = $('inputRewriteDomain');
      const ipInp = $('inputRewriteIp');
      try {
        const res = await api.addDnsRewrite(domInp.value, ipInp.value);
        domInp.value = '';
        ipInp.value = '';
        showToast(`Đã thêm ánh xạ ${res.entry.domain} → ${res.entry.ip}`);
      } catch (err) {
        showToast(err.message, 'err');
      }
    };
    $('btnAddRewrite').addEventListener('click', addRewrite);
    $('inputRewriteDomain').addEventListener('keydown', (e) => { if (e.key === 'Enter') addRewrite(); });
    $('inputRewriteIp').addEventListener('keydown', (e) => { if (e.key === 'Enter') addRewrite(); });

    $('dnsRewritesList').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-act="remove-rewrite"]');
      if (!btn) return;
      await api.removeDnsRewrite(btn.dataset.id);
      showToast('Đã xóa ánh xạ tên miền nội bộ.');
    });
    $('dnsRewritesList').addEventListener('change', async (e) => {
      const inp = e.target.closest('input[data-act="toggle-rewrite"]');
      if (!inp) return;
      await api.toggleDnsRewrite(inp.dataset.id, inp.checked);
      showToast(inp.checked ? 'Đã bật ánh xạ nội bộ.' : 'Đã tạm tắt ánh xạ nội bộ.');
    });

    // Telegram Remote Control events
    $('inpTgToken').addEventListener('input', () => { telegramTokenDirty = true; });
    $('btnToggleTgTokenVis').addEventListener('click', () => {
      const inp = $('inpTgToken');
      const isPwd = inp.type === 'password';
      inp.type = isPwd ? 'text' : 'password';
      $('btnToggleTgTokenVis').textContent = isPwd ? 'Ẩn' : 'Hiện';
    });

    $('btnSaveTgToken').addEventListener('click', async () => {
      const token = $('inpTgToken').value.trim();
      if (!token) {
        showToast('Vui lòng nhập Telegram Bot Token.', 'err');
        return;
      }
      try {
        $('btnSaveTgToken').disabled = true;
        telegramTokenDirty = false;
        const st = await api.saveTelegramConfig({ botToken: token, enabled: true });
        renderTelegramView(st, { botToken: token });
        showToast(`Đã kết nối thành công với Bot @${(st.botInfo && st.botInfo.username) || 'Telegram'}!`);
      } catch (err) {
        showToast(`Không kết nối được Bot: ${err.message}`, 'err');
      } finally {
        $('btnSaveTgToken').disabled = false;
      }
    });

    $('toggleTelegramBot').addEventListener('change', async (e) => {
      const want = e.target.checked;
      const token = $('inpTgToken').value.trim();
      if (want && !token) {
        e.target.checked = false;
        showToast('Hãy nhập Telegram Bot Token trước khi bật Bot.', 'err');
        return;
      }
      try {
        telegramTokenDirty = false;
        const st = await api.saveTelegramConfig({ enabled: want, botToken: token });
        renderTelegramView(st, { botToken: token });
        showToast(want ? 'Đã bật điều khiển từ xa qua Telegram!' : 'Đã tắt Bot Telegram.');
      } catch (err) {
        e.target.checked = false;
        showToast(`Lỗi khởi động Bot: ${err.message}`, 'err');
      }
    });

    $('btnTgTestConn').addEventListener('click', async () => {
      const token = $('inpTgToken').value.trim();
      try {
        const res = await api.testTelegramToken(token);
        showToast(`Kết nối hợp lệ! Bot: @${res.botInfo.username} (${res.botInfo.first_name})`);
      } catch (err) {
        showToast(`Token không hợp lệ: ${err.message}`, 'err');
      }
    });

    $('btnTgSendTest').addEventListener('click', async () => {
      try {
        const res = await api.sendTelegramTest();
        showToast(`Đã gửi tin nhắn thử tới ${res.sent} tài khoản Telegram!`);
      } catch (err) {
        showToast(err.message, 'err');
      }
    });

    $('btnTgGenPair').addEventListener('click', async () => {
      const pair = await api.generateTelegramPairCode();
      showToast(`Đã tạo mã ghép nối: /pair ${pair.code} (hết hạn sau 5 phút).`);
    });

    $('btnCopyPairCmd').addEventListener('click', async () => {
      const cmd = $('tgPairCmdText').textContent;
      await api.copyText(cmd);
      showToast(`Đã sao chép lệnh "${cmd}"!`);
    });

    $('btnTgAddManualUser').addEventListener('click', async () => {
      const chatId = $('inpTgManualChatId').value.trim();
      const name = $('inpTgManualName').value.trim();
      try {
        await api.addTelegramUser(chatId, name);
        $('inpTgManualChatId').value = '';
        $('inpTgManualName').value = '';
        showToast('Đã thêm tài khoản Telegram được phép điều khiển.');
      } catch (err) {
        showToast(err.message, 'err');
      }
    });

    $('tgAllowedUsersList').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-act="tg-del-user"]');
      if (!btn) return;
      await api.removeTelegramUser(btn.dataset.chatId);
      showToast('Đã gỡ quyền điều khiển của tài khoản Telegram.');
    });

    const tgNotifyToggle = (id, key) => {
      $(id).addEventListener('change', async (e) => {
        try {
          await api.saveTelegramConfig({ [key]: e.target.checked });
          showToast('Đã lưu tùy chọn thông báo Telegram.');
        } catch (err) {
          showToast(err.message, 'err');
        }
      });
    };
    tgNotifyToggle('chkTgNotifyPhish', 'notifyPhishing');
    tgNotifyToggle('chkTgNotifyIp', 'notifyIpChange');
    tgNotifyToggle('chkTgNotifyNewDev', 'notifyNewDevice');
    tgNotifyToggle('chkTgDailyDigest', 'dailyDigestEnabled');

    $('inpTgDigestTime').addEventListener('input', () => { tgDigestTimeDirty = true; });
    $('btnTgSaveDigestTime').addEventListener('click', async () => {
      const val = $('inpTgDigestTime').value || '21:00';
      tgDigestTimeDirty = false;
      try {
        await api.saveTelegramConfig({ dailyDigestTime: val });
        showToast(`Đã đặt giờ gửi báo cáo tổng kết hằng ngày lúc ${val}.`);
      } catch (err) {
        showToast(err.message, 'err');
      }
    });
    $('btnTgSendDigestNow').addEventListener('click', async () => {
      try {
        const res = await api.sendTelegramDigestNow();
        if (res && res.sent > 0) {
          showToast(`Đã gửi báo cáo tổng kết tới ${res.sent} tài khoản Telegram!`);
        } else {
          showToast('Chưa có tài khoản Telegram nào hoặc Bot chưa bật.', 'err');
        }
      } catch (err) {
        showToast(err.message, 'err');
      }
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
    instantToggle('chkCnameCloak', 'cnameCloakingEnabled');
    instantToggle('chkCanaryGuard', 'blockCanaryDomains');
    instantToggle('chkOptimisticCache', 'optimisticCacheEnabled');
    instantToggle('chkMinimizeTray', 'minimizeToTrayOnClose');
    instantToggle('chkAutoUpdate', 'autoUpdateLists');
    instantToggle('chkAutoAppUpdate', 'autoCheckAppUpdates');

    // 1-Click Diagnostics & Upstream Benchmark
    $('btnRunDiagnostics').addEventListener('click', async () => {
      const btn = $('btnRunDiagnostics');
      btn.disabled = true;
      btn.textContent = 'Đang kiểm tra & đo tốc độ...';
      try {
        const res = await api.runDiagnostics();
        renderDiagnosticsResult(res);
        showToast('Đã hoàn tất chẩn đoán mạng & đo độ trễ DNS!');
      } catch (err) {
        showToast(`Lỗi chẩn đoán: ${err.message}`, 'err');
      } finally {
        btn.disabled = false;
        btn.textContent = 'Chạy chẩn đoán & Đo tốc độ';
      }
    });

    $('btnUseFastestDns').addEventListener('click', async () => {
      if (!lastDiagnostics || !lastDiagnostics.fastestUpstream) return;
      const best = lastDiagnostics.fastestUpstream;
      await api.updateSettings({ upstreamPreset: best.id });
      showToast(`Đã chuyển máy chủ DNS sang ${best.name} (${best.latencyMs} ms)!`);
    });

    // Auto-start with Windows (Task Scheduler - no UAC)
    $('chkAutoStartWin').addEventListener('change', async (e) => {
      const want = e.target.checked;
      try {
        await api.setAutoStart(want);
        showToast(want ? 'Đã bật tự khởi động cùng Windows (không hỏi UAC).' : 'Đã tắt tự khởi động cùng Windows.');
      } catch (err) {
        e.target.checked = !want;
        showToast(err.message, 'err');
      }
    });

    // Export / Import Config Backup
    $('btnExportConfig').addEventListener('click', async () => {
      try {
        const res = await api.exportConfig();
        if (res && res.ok) showToast('Đã xuất sao lưu cấu hình thành công!');
      } catch (err) {
        showToast(`Lỗi xuất cấu hình: ${err.message}`, 'err');
      }
    });

    $('btnImportConfig').addEventListener('click', async () => {
      try {
        const res = await api.importConfig();
        if (res && res.ok) showToast('Đã khôi phục cấu hình từ tệp sao lưu!');
      } catch (err) {
        showToast(`Lỗi nhập cấu hình: ${err.message}`, 'err');
      }
    });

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

    $('btnOpenUpdateFolder').addEventListener('click', async () => {
      const res = await api.openUpdateFolder();
      if (res && !res.ok && res.error) showToast(res.error, 'err');
    });

    $('btnInstallUpdate').addEventListener('click', async () => {
      const btn = $('btnInstallUpdate');
      btn.disabled = true;
      btn.textContent = 'Đang khởi chạy trình cài đặt...';
      try {
        await api.installUpdate();
        showToast('Đã khởi chạy trình cài đặt! Ứng dụng đang thoát để nâng cấp...');
      } catch (err) {
        btn.disabled = false;
        btn.textContent = 'Cài đặt & Khởi động lại';
        const cleanMsg = String((err && err.message) || 'Không thể khởi chạy trình cài đặt.')
          .replace(/^Error invoking remote method '[^']+':\s*(Error:\s*)?/i, '');
        showToast(cleanMsg, 'err');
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
        drawTrafficChart(appState.dashboard);
      }
    });
  }

  // ---- Init & Subscriptions ----
  async function init() {
    bindEvents();

    api.onStateUpdate((state) => {
      renderAll(state);
    });

    api.onStatsTick((tick) => {
      applyStatsTick(tick);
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

    api.onSecurityAlert((alert) => {
      showToast(`⚠️ Đã chặn trang lừa đảo "${alert.domain}" trên ${alert.deviceName}`, 'err');
    });

    api.onTelegramState((tgState) => {
      if (appState) appState.telegram = tgState;
      renderTelegramView(tgState, appState && appState.config ? appState.config.telegram : {});
    });

    const initialState = await api.getState();
    renderAll(initialState);
  }

  init();
})();
