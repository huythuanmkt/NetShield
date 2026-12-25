'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { EventEmitter } = require('events');
const { spawn } = require('child_process');

const DEFAULT_REPO = 'huythuanmkt/NetShield';

function parseSemver(raw) {
  const clean = String(raw || '').trim().replace(/^v/i, '').split('-')[0];
  const parts = clean.split('.').map((n) => parseInt(n, 10));
  return [parts[0] || 0, parts[1] || 0, parts[2] || 0];
}

function isNewerVersion(remoteVer, currentVer) {
  const r = parseSemver(remoteVer);
  const c = parseSemver(currentVer);
  for (let i = 0; i < 3; i++) {
    if (r[i] > c[i]) return true;
    if (r[i] < c[i]) return false;
  }
  return false;
}

/**
 * Select the right Windows installer (.exe) asset for current architecture (win64 / win86).
 * Explicitly excludes portable archives/executables.
 */
function pickWindowsInstallerAsset(assets, arch = process.arch) {
  if (!Array.isArray(assets) || assets.length === 0) return null;
  const exes = assets.filter((a) => {
    const name = String((a && a.name) || '').toLowerCase();
    return name.endsWith('.exe') && !name.includes('portable');
  });
  if (exes.length === 0) return null;

  const is64 = arch === 'x64' || arch === 'arm64';
  const patterns = is64
    ? [/win64/i, /x64/i, /amd64/i, /64bit/i]
    : [/win86/i, /ia32/i, /x86/i, /win32/i, /32bit/i];

  for (const re of patterns) {
    const found = exes.find((a) => re.test(a.name));
    if (found) return found;
  }

  // Fallback to a setup exe if single universal installer exists
  const setup = exes.find((a) => /setup|installer/i.test(a.name));
  return setup || exes[0];
}

class AppUpdater extends EventEmitter {
  constructor({ currentVersion, store, repo = DEFAULT_REPO, apiBase = 'https://api.github.com' }) {
    super();
    this.currentVersion = String(currentVersion || '1.0.0').replace(/^v/i, '');
    this.store = store;
    this.repo = repo;
    this.apiBase = apiBase.replace(/\/+$/, '');
    this.downloadAbort = null;

    this.state = {
      status: 'idle', // 'idle' | 'checking' | 'up-to-date' | 'available' | 'downloading' | 'downloaded' | 'error'
      currentVersion: this.currentVersion,
      archLabel: process.arch === 'ia32' ? 'win86 (32-bit)' : 'win64 (64-bit)',
      latestVersion: null,
      releaseName: null,
      releaseNotes: '',
      publishedAt: null,
      releaseUrl: `https://github.com/${this.repo}/releases`,
      asset: null,
      downloadedPath: null,
      progress: {
        percent: 0,
        transferred: 0,
        total: 0,
      },
      lastCheckedAt: null,
      error: null,
      needsAuthHint: false,
    };
  }

  getState() {
    return {
      ...this.state,
      progress: { ...this.state.progress },
      asset: this.state.asset ? { ...this.state.asset } : null,
    };
  }

  _setState(patch) {
    Object.assign(this.state, patch);
    this.emit('state', this.getState());
  }

  _getAuthHeaders(accept = 'application/vnd.github+json') {
    const token = String((this.store && this.store.get('githubToken')) || '').trim();
    const headers = {
      Accept: accept,
      'User-Agent': `NetShield-DNS/${this.currentVersion}`,
    };
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
    return headers;
  }

  async checkForUpdates() {
    if (this.state.status === 'checking' || this.state.status === 'downloading') {
      return this.getState();
    }

    this._setState({
      status: 'checking',
      error: null,
      needsAuthHint: false,
    });

    const url = `${this.apiBase}/repos/${this.repo}/releases/latest`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);

    try {
      const res = await fetch(url, {
        headers: this._getAuthHeaders('application/vnd.github+json'),
        signal: controller.signal,
      });

      if (res.status === 404 || res.status === 401 || res.status === 403) {
        const hasToken = Boolean(String((this.store && this.store.get('githubToken')) || '').trim());
        const msg =
          res.status === 404 && !hasToken
            ? 'Không tìm thấy bản phát hành (nếu kho GitHub đang ở chế độ Private, hãy nhập GitHub Token có quyền đọc Releases).'
            : res.status === 401 || res.status === 403
              ? 'GitHub Token không hợp lệ hoặc đã hết hạn.'
              : 'Chưa có bản phát hành (Release) nào trên GitHub.';
        this._setState({
          status: 'error',
          error: msg,
          needsAuthHint: !hasToken || res.status === 401 || res.status === 403,
          lastCheckedAt: new Date().toISOString(),
        });
        return this.getState();
      }

      if (!res.ok) {
        throw new Error(`GitHub API trả về HTTP ${res.status}`);
      }

      const release = await res.json();
      const latestVersion = String(release.tag_name || release.name || '').replace(/^v/i, '').trim();
      const asset = pickWindowsInstallerAsset(release.assets, process.arch);

      if (!latestVersion) {
        throw new Error('Dữ liệu bản phát hành không hợp lệ.');
      }

      const hasUpdate = isNewerVersion(latestVersion, this.currentVersion);
      const alreadyDownloaded =
        this.state.downloadedPath &&
        this.state.latestVersion === latestVersion &&
        fs.existsSync(this.state.downloadedPath);

      this._setState({
        status: !hasUpdate ? 'up-to-date' : alreadyDownloaded ? 'downloaded' : 'available',
        latestVersion,
        releaseName: release.name || `v${latestVersion}`,
        releaseNotes: release.body || '',
        publishedAt: release.published_at || null,
        releaseUrl: release.html_url || `https://github.com/${this.repo}/releases`,
        asset: asset
          ? {
              id: asset.id,
              name: asset.name,
              size: asset.size || 0,
              apiUrl: asset.url,
              browserUrl: asset.browser_download_url,
            }
          : null,
        lastCheckedAt: new Date().toISOString(),
        error: null,
        needsAuthHint: false,
      });

      return this.getState();
    } catch (err) {
      const msg =
        err.name === 'AbortError'
          ? 'Hết thời gian kết nối tới GitHub (timeout).'
          : err.message || 'Không thể kiểm tra cập nhật.';
      this._setState({
        status: 'error',
        error: msg,
        lastCheckedAt: new Date().toISOString(),
      });
      return this.getState();
    } finally {
      clearTimeout(timer);
    }
  }

  async downloadUpdate() {
    if (this.state.status === 'downloading') return this.getState();
    const asset = this.state.asset;
    if (!asset) {
      this._setState({
        status: 'error',
        error: `Không tìm thấy tệp cài đặt phù hợp cho phiên bản ${this.state.archLabel} trong bản phát hành này.`,
      });
      return this.getState();
    }

    const token = String((this.store && this.store.get('githubToken')) || '').trim();
    // Private repo assets MUST be downloaded via asset.apiUrl with Accept: application/octet-stream
    const downloadUrl = token && asset.apiUrl ? asset.apiUrl : asset.browserUrl || asset.apiUrl;
    const headers = this._getAuthHeaders('application/octet-stream');

    const updateDir = path.join(os.tmpdir(), 'NetShield-Updates');
    fs.mkdirSync(updateDir, { recursive: true });
    const safeName = path.basename(asset.name).replace(/[^a-zA-Z0-9._-]/g, '_');
    const finalPath = path.join(updateDir, safeName);
    const tmpPath = `${finalPath}.part`;

    const controller = new AbortController();
    this.downloadAbort = controller;

    this._setState({
      status: 'downloading',
      error: null,
      downloadedPath: null,
      progress: { percent: 0, transferred: 0, total: asset.size || 0 },
    });

    try {
      const res = await fetch(downloadUrl, {
        headers,
        redirect: 'follow',
        signal: controller.signal,
      });

      if (!res.ok) {
        throw new Error(`Không thể tải bản cài đặt (HTTP ${res.status}).`);
      }

      const contentLen = parseInt(res.headers.get('content-length') || '0', 10);
      const total = contentLen || asset.size || 0;
      const writer = fs.createWriteStream(tmpPath);
      const reader = res.body.getReader();

      let transferred = 0;
      let lastEmit = 0;

      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!writer.write(value)) {
            await new Promise((r) => writer.once('drain', r));
          }
          transferred += value.byteLength;
          const now = Date.now();
          if (now - lastEmit >= 120) {
            lastEmit = now;
            const percent = total > 0 ? Math.min(99, Math.round((transferred / total) * 100)) : 0;
            this._setState({
              progress: { percent, transferred, total },
            });
          }
        }
      } finally {
        await new Promise((resolve, reject) => {
          writer.on('finish', resolve);
          writer.on('error', reject);
          writer.end();
        });
      }

      if (fs.existsSync(finalPath)) {
        try {
          fs.unlinkSync(finalPath);
        } catch {
          // ignore
        }
      }
      fs.renameSync(tmpPath, finalPath);

      this.downloadAbort = null;
      this._setState({
        status: 'downloaded',
        downloadedPath: finalPath,
        progress: { percent: 100, transferred, total: total || transferred },
        error: null,
      });

      return this.getState();
    } catch (err) {
      this.downloadAbort = null;
      try {
        if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
      } catch {
        // ignore
      }

      if (err.name === 'AbortError') {
        this._setState({
          status: 'available',
          error: null,
          progress: { percent: 0, transferred: 0, total: asset.size || 0 },
        });
        return this.getState();
      }

      this._setState({
        status: 'error',
        error: err.message || 'Lỗi khi tải tệp cập nhật.',
      });
      return this.getState();
    }
  }

  cancelDownload() {
    if (this.downloadAbort) {
      this.downloadAbort.abort();
      this.downloadAbort = null;
    }
    return this.getState();
  }

  /**
   * Launch the downloaded Windows NSIS installer detached.
   * Caller should cleanly restore Windows DNS, remove firewall rules, and exit the app.
   */
  launchInstaller() {
    const filePath = this.state.downloadedPath;
    if (!filePath || !fs.existsSync(filePath)) {
      throw new Error('Không tìm thấy tệp cài đặt đã tải về. Vui lòng tải lại.');
    }

    if (process.platform === 'win32') {
      // Launch installer cleanly via PowerShell Start-Process so UAC elevation works reliably
      const child = spawn(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-ExecutionPolicy',
          'Bypass',
          '-Command',
          'Start-Process -FilePath $env:NS_INSTALLER',
        ],
        {
          detached: true,
          stdio: 'ignore',
          windowsHide: true,
          env: { ...process.env, NS_INSTALLER: filePath },
        }
      );
      child.unref();
      return { ok: true, installerPath: filePath };
    }

    throw new Error('Tính năng cài đặt tự động chỉ hỗ trợ Windows.');
  }
}

module.exports = {
  AppUpdater,
  parseSemver,
  isNewerVersion,
  pickWindowsInstallerAsset,
  DEFAULT_REPO,
};
