'use strict';

const os = require('os');
const { execFile, execFileSync } = require('child_process');

const VIRTUAL_ADAPTER_REGEX = /(vethernet|wsl|hyper-v|vmware|virtualbox|loopback|tailscale|zerotier|npcap|bluetooth|tap-windows|wireguard|openvpn|radmin|hamachi|teredo|isatap|wan miniport|kernel debug)/i;

function encodePsCommand(script) {
  const full = `$ProgressPreference = 'SilentlyContinue'; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $ErrorActionPreference = 'Stop';\n${script}`;
  return Buffer.from(full, 'utf16le').toString('base64');
}

function runPs(script, timeoutMs = 20000) {
  return new Promise((resolve, reject) => {
    const encoded = encodePsCommand(script);
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded],
      { timeout: timeoutMs, windowsHide: true, maxBuffer: 4 * 1024 * 1024 },
      (err, stdout, stderr) => {
        if (err) {
          const msg = (stderr || stdout || err.message || '').trim();
          reject(new Error(msg || 'Lỗi thực thi PowerShell'));
          return;
        }
        resolve((stdout || '').trim());
      }
    );
  });
}

function runPsSync(script, timeoutMs = 8000) {
  const encoded = encodePsCommand(script);
  return execFileSync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded],
    { timeout: timeoutMs, windowsHide: true, encoding: 'utf8' }
  );
}

function isAdministrator() {
  if (process.platform !== 'win32') return false;
  try {
    execFileSync('net', ['session'], { stdio: 'ignore', windowsHide: true, timeout: 3000 });
    return true;
  } catch {
    return false;
  }
}

function getFastLocalLanIps() {
  const ifaces = os.networkInterfaces();
  const candidates = [];

  for (const [name, addrs] of Object.entries(ifaces)) {
    if (!addrs) continue;
    const isVirtual = VIRTUAL_ADAPTER_REGEX.test(name);
    const isWifi = /wi-?fi|wlan|wireless/i.test(name);
    for (const addr of addrs) {
      if (addr.family !== 'IPv4' || addr.internal) continue;
      if (addr.address.startsWith('169.254.')) continue;
      let score = 0;
      if (!isVirtual) score += 100;
      if (isWifi) score += 50;
      if (addr.address.startsWith('192.168.')) score += 20;
      else if (addr.address.startsWith('10.')) score += 15;
      else if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(addr.address)) score += 10;
      candidates.push({ ip: addr.address, name, score, isVirtual, isWifi });
    }
  }

  candidates.sort((a, b) => b.score - a.score);
  return candidates.map((c) => c.ip);
}

function getWifiSsid() {
  if (process.platform !== 'win32') return Promise.resolve(null);
  return new Promise((resolve) => {
    execFile('netsh', ['wlan', 'show', 'interfaces'], { windowsHide: true, timeout: 4000 }, (err, stdout) => {
      if (err || !stdout) return resolve(null);
      const match = stdout.match(/^\s*SSID\s*:\s*(.+)$/m);
      if (match && match[1]) {
        const ssid = match[1].trim();
        if (ssid && ssid !== '') return resolve(ssid);
      }
      resolve(null);
    });
  });
}

function checkFirewallRuleActive() {
  if (process.platform !== 'win32') return Promise.resolve(false);
  return new Promise((resolve) => {
    execFile(
      'netsh',
      ['advfirewall', 'firewall', 'show', 'rule', 'name=NetShield DNS - LAN UDP'],
      { windowsHide: true, timeout: 4000 },
      (err, stdout) => {
        if (err || !stdout) return resolve(false);
        resolve(/NetShield DNS - LAN UDP/i.test(stdout) && /Enabled:\s*Yes/i.test(stdout));
      }
    );
  });
}

async function getConnectionProfiles() {
  if (process.platform !== 'win32') return {};
  try {
    const raw = await runPs(
      `@((Get-NetConnectionProfile -ErrorAction SilentlyContinue) | ForEach-Object { [PSCustomObject]@{ ifIndex = [int]$_.InterfaceIndex; category = $_.NetworkCategory.ToString(); name = $_.Name } }) | ConvertTo-Json -Depth 3`,
      4500
    );
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    const list = Array.isArray(parsed) ? parsed : [parsed];
    const map = {};
    for (const p of list) {
      if (p && p.ifIndex !== undefined) {
        map[Number(p.ifIndex)] = { category: p.category || 'Unknown', name: p.name || '' };
      }
    }
    return map;
  } catch {
    return {};
  }
}

async function getNetworkInfo() {
  const fastIps = getFastLocalLanIps();
  const [ssid, firewallEnabled, profMap] = await Promise.all([
    getWifiSsid(),
    checkFirewallRuleActive(),
    getConnectionProfiles(),
  ]);

  if (process.platform !== 'win32') {
    return {
      isAdmin: false,
      ssid,
      primaryIp: fastIps[0] || '127.0.0.1',
      lanIps: fastIps,
      adapters: [],
      primaryAdapter: null,
      firewallEnabled: false,
    };
  }

  const psScript = `
    $result = @()
    $nics = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
    foreach ($n in $nics) {
      if ($n.OperationalStatus -ne 'Up') { continue }
      $props = $n.GetIPProperties()
      $ipv4Prop = $null
      try { $ipv4Prop = $props.GetIPv4Properties() } catch {}
      $ifIndex = if ($ipv4Prop) { [int]$ipv4Prop.Index } else { -1 }
      $ip4 = $null
      foreach ($ua in $props.UnicastAddresses) {
        if ($ua.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
          $s = $ua.Address.IPAddressToString
          if ($s -notlike '169.254.*' -and $s -ne '127.0.0.1') { $ip4 = $s; break }
        }
      }
      if (-not $ip4) { continue }

      $gw = $null
      foreach ($g in $props.GatewayAddresses) {
        if ($g.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
          $gw = $g.Address.IPAddressToString; break
        }
      }

      $dns4 = @()
      $dns6 = @()
      foreach ($d in $props.DnsAddresses) {
        if ($d.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
          $dns4 += $d.IPAddressToString
        } elseif ($d.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
          $dns6 += $d.IPAddressToString
        }
      }

      $isWifi = ($n.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Wireless80211) -or
                ($n.Name -match 'Wi-?Fi|WLAN|Wireless') -or
                ($n.Description -match 'Wi-?Fi|Wireless|802\\.11')

      $result += [PSCustomObject]@{
        name = $n.Name
        description = $n.Description
        ifIndex = $ifIndex
        mac = $n.GetPhysicalAddress().ToString()
        ipv4 = $ip4
        gateway = $gw
        dns4 = $dns4
        dns6 = $dns6
        isWifi = $isWifi
      }
    }
    [PSCustomObject]@{ adapters = $result } | ConvertTo-Json -Depth 5
  `;

  try {
    const raw = await runPs(psScript, 10000);
    const parsed = raw ? JSON.parse(raw) : { adapters: [] };
    const rawAdapters = Array.isArray(parsed.adapters)
      ? parsed.adapters
      : parsed.adapters
        ? [parsed.adapters]
        : [];

    const adapters = rawAdapters
      .filter((a) => a && a.ipv4)
      .map((a) => {
        const isVirtual = VIRTUAL_ADAPTER_REGEX.test(`${a.name} ${a.description}`);
        const dns4 = Array.isArray(a.dns4) ? a.dns4.filter(Boolean) : a.dns4 ? [a.dns4] : [];
        const dns6 = Array.isArray(a.dns6) ? a.dns6.filter(Boolean) : a.dns6 ? [a.dns6] : [];
        const pInfo = profMap[Number(a.ifIndex)] || null;
        let score = 0;
        if (!isVirtual) score += 100;
        if (a.gateway) score += 60;
        if (a.isWifi) score += 40;
        if (a.ipv4 && a.ipv4.startsWith('192.168.')) score += 15;
        return {
          ...a,
          dns4,
          dns6,
          profileCategory: pInfo ? pInfo.category : 'Unknown',
          profileName: pInfo ? pInfo.name : '',
          isVirtual,
          isPointingToLocal: dns4.includes('127.0.0.1'),
          score,
        };
      })
      .sort((a, b) => b.score - a.score);

    const physicalAdapters = adapters.filter((a) => !a.isVirtual);
    const primaryAdapter = physicalAdapters[0] || adapters[0] || null;
    const lanIps = adapters.map((a) => a.ipv4).filter(Boolean);

    return {
      isAdmin: isAdministrator(),
      ssid: ssid || (primaryAdapter && primaryAdapter.isWifi ? primaryAdapter.profileName : null),
      primaryIp: (primaryAdapter && primaryAdapter.ipv4) || fastIps[0] || '127.0.0.1',
      lanIps: lanIps.length > 0 ? lanIps : fastIps,
      adapters: physicalAdapters.length > 0 ? physicalAdapters : adapters,
      allAdapters: adapters,
      primaryAdapter,
      firewallEnabled,
    };
  } catch (err) {
    return {
      isAdmin: isAdministrator(),
      ssid,
      primaryIp: fastIps[0] || '127.0.0.1',
      lanIps: fastIps,
      adapters: [],
      primaryAdapter: null,
      firewallEnabled,
      error: err.message,
    };
  }
}

async function flushWindowsDns() {
  if (process.platform !== 'win32') return;
  return new Promise((resolve) => {
    execFile('ipconfig', ['/flushdns'], { windowsHide: true, timeout: 5000 }, () => resolve());
  });
}

async function enableSystemDns(store, { blockIpv6Leak = true } = {}) {
  if (process.platform !== 'win32') return { ok: false, reason: 'not-windows' };
  if (!isAdministrator()) {
    throw new Error('Cần quyền Quản trị (Administrator) để tự động cấu hình DNS cho Windows.');
  }

  const netInfo = await getNetworkInfo();
  const targets = (netInfo.adapters || []).filter((a) => !a.isVirtual && a.ipv4);
  if (targets.length === 0) {
    throw new Error('Không tìm thấy card mạng Wi-Fi hoặc Ethernet đang kết nối.');
  }

  // Save backup ONLY if no backup exists yet (prevents overwriting original ISP/DHCP DNS with 127.0.0.1)
  let backup = store.readDnsBackup();
  if (!backup || !Array.isArray(backup.adapters) || backup.adapters.length === 0) {
    backup = {
      savedAt: new Date().toISOString(),
      adapters: targets.map((a) => ({
        ifIndex: a.ifIndex,
        name: a.name,
        dns4: (a.dns4 || []).filter((ip) => ip !== '127.0.0.1'),
        dns6: (a.dns6 || []).filter((ip) => ip !== '::1'),
      })),
    };
    store.writeDnsBackup(backup);
  }

  const commands = [];
  for (const a of targets) {
    const idx = Number(a.ifIndex);
    if (!Number.isInteger(idx)) continue;
    commands.push(`Set-DnsClientServerAddress -InterfaceIndex ${idx} -ServerAddresses @('127.0.0.1')`);
    if (blockIpv6Leak) {
      commands.push(`try { Set-DnsClientServerAddress -InterfaceIndex ${idx} -ServerAddresses @('::1') -ErrorAction SilentlyContinue } catch {}`);
    }
  }

  await runPs(commands.join('\n'), 15000);
  await flushWindowsDns();

  return {
    ok: true,
    configuredAdapters: targets.map((a) => a.name),
  };
}

function buildRestorePsScript(backup) {
  const lines = [];
  if (backup && Array.isArray(backup.adapters) && backup.adapters.length > 0) {
    for (const a of backup.adapters) {
      const idx = Number(a.ifIndex);
      if (!Number.isInteger(idx)) continue;
      const orig4 = Array.isArray(a.dns4) ? a.dns4.filter((ip) => ip && ip !== '127.0.0.1') : [];
      const orig6 = Array.isArray(a.dns6) ? a.dns6.filter((ip) => ip && ip !== '::1') : [];

      lines.push(`try { Set-DnsClientServerAddress -InterfaceIndex ${idx} -ResetServerAddresses -ErrorAction SilentlyContinue } catch {}`);
      if (orig4.length > 0) {
        const list4 = orig4.map((ip) => `'${ip.replace(/'/g, '')}'`).join(',');
        lines.push(`try { Set-DnsClientServerAddress -InterfaceIndex ${idx} -ServerAddresses @(${list4}) -ErrorAction SilentlyContinue } catch {}`);
      }
      if (orig6.length > 0) {
        const list6 = orig6.map((ip) => `'${ip.replace(/'/g, '')}'`).join(',');
        lines.push(`try { Set-DnsClientServerAddress -InterfaceIndex ${idx} -ServerAddresses @(${list6}) -ErrorAction SilentlyContinue } catch {}`);
      }
    }
  } else {
    // Fallback: reset any active adapter currently pointing to 127.0.0.1 or ::1 back to DHCP
    lines.push(`
      $adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }
      foreach ($a in $adapters) {
        $d4 = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        $d6 = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses)
        if (($d4 -contains '127.0.0.1') -or ($d6 -contains '::1')) {
          try { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue } catch {}
        }
      }
    `);
  }
  return lines.join('\n');
}

async function restoreSystemDns(store) {
  if (process.platform !== 'win32') return { ok: false };
  if (!isAdministrator()) return { ok: false, reason: 'not-admin' };

  const backup = store ? store.readDnsBackup() : null;
  const script = buildRestorePsScript(backup);
  await runPs(script, 15000);
  await flushWindowsDns();
  if (store) store.clearDnsBackup();
  return { ok: true };
}

function restoreSystemDnsSync(store) {
  if (process.platform !== 'win32') return false;
  if (!isAdministrator()) return false;
  try {
    const backup = store ? store.readDnsBackup() : null;
    const script = buildRestorePsScript(backup);
    runPsSync(script, 8000);
    try {
      execFileSync('ipconfig', ['/flushdns'], { stdio: 'ignore', windowsHide: true, timeout: 3000 });
    } catch {
      // ignore
    }
    if (store) store.clearDnsBackup();
    return true;
  } catch {
    return false;
  }
}

async function enableWifiFirewall(dnsPort = 53, setupPort = 8530) {
  if (process.platform !== 'win32') return { ok: false };
  if (!isAdministrator()) {
    throw new Error('Cần quyền Quản trị (Administrator) để mở Windows Firewall cho mạng Wi-Fi LAN.');
  }

  const dPort = Number(dnsPort) || 53;
  const sPort = Number(setupPort) || 8530;

  const script = `
    Get-NetFirewallRule -DisplayName 'NetShield DNS*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName 'NetShield DNS - LAN UDP' -Direction Inbound -Action Allow -Protocol UDP -LocalPort ${dPort} -RemoteAddress LocalSubnet -Profile Private,Domain | Out-Null
    New-NetFirewallRule -DisplayName 'NetShield DNS - LAN TCP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort ${dPort} -RemoteAddress LocalSubnet -Profile Private,Domain | Out-Null
    New-NetFirewallRule -DisplayName 'NetShield DNS - Phone Setup' -Direction Inbound -Action Allow -Protocol TCP -LocalPort ${sPort} -RemoteAddress LocalSubnet -Profile Private,Domain | Out-Null
  `;
  await runPs(script, 15000);
  return { ok: true };
}

async function disableWifiFirewall() {
  if (process.platform !== 'win32') return { ok: false };
  if (!isAdministrator()) return { ok: false, reason: 'not-admin' };
  const script = `Get-NetFirewallRule -DisplayName 'NetShield DNS*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue`;
  await runPs(script, 10000);
  return { ok: true };
}

function disableWifiFirewallSync() {
  if (process.platform !== 'win32' || !isAdministrator()) return false;
  try {
    runPsSync(
      `Get-NetFirewallRule -DisplayName 'NetShield DNS*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue`,
      5000
    );
    return true;
  } catch {
    return false;
  }
}

async function setNetworkProfilePrivate(ifIndex) {
  if (process.platform !== 'win32') return { ok: false };
  if (!isAdministrator()) {
    throw new Error('Cần quyền Quản trị (Administrator) để chuyển cấu hình mạng sang Riêng tư (Private).');
  }
  const idx = Number(ifIndex);
  if (!Number.isInteger(idx)) throw new Error('Interface index không hợp lệ.');
  await runPs(`Set-NetConnectionProfile -InterfaceIndex ${idx} -NetworkCategory Private`, 10000);
  return { ok: true };
}

async function checkPort53Owner() {
  if (process.platform !== 'win32') return null;
  const script = `
    $ep = Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($ep) {
      $proc = Get-Process -Id $ep.OwningProcess -ErrorAction SilentlyContinue
      [PSCustomObject]@{
        pid = $ep.OwningProcess
        name = if ($proc) { $proc.ProcessName } else { 'Unknown' }
        address = $ep.LocalAddress
      } | ConvertTo-Json
    }
  `;
  try {
    const out = await runPs(script, 6000);
    return out ? JSON.parse(out) : null;
  } catch {
    return null;
  }
}

module.exports = {
  isAdministrator,
  getFastLocalLanIps,
  getWifiSsid,
  getNetworkInfo,
  flushWindowsDns,
  enableSystemDns,
  restoreSystemDns,
  restoreSystemDnsSync,
  enableWifiFirewall,
  disableWifiFirewall,
  disableWifiFirewallSync,
  setNetworkProfilePrivate,
  checkPort53Owner,
};
