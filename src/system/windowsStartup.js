'use strict';

const { execFile } = require('child_process');

const TASK_NAME = 'NetShieldDNS_AutoStart';

function runPs(script, timeoutMs = 12000) {
  const full = `$ProgressPreference = 'SilentlyContinue'; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $ErrorActionPreference = 'Stop';\n${script}`;
  const encoded = Buffer.from(full, 'utf16le').toString('base64');
  return new Promise((resolve, reject) => {
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded],
      { timeout: timeoutMs, windowsHide: true },
      (err, stdout, stderr) => {
        if (err) {
          reject(new Error((stderr || stdout || err.message || 'PowerShell error').trim()));
          return;
        }
        resolve((stdout || '').trim());
      }
    );
  });
}

async function isAutoStartEnabled() {
  if (process.platform !== 'win32') return false;
  return new Promise((resolve) => {
    execFile('schtasks', ['/Query', '/TN', TASK_NAME], { windowsHide: true, timeout: 4000 }, (err) => {
      resolve(!err);
    });
  });
}

/**
 * Register a Windows Scheduled Task running at user logon with RunLevel Highest
 * so NetShield starts automatically minimized to System Tray WITHOUT showing a UAC popup.
 */
async function enableAutoStart({ exePath, appPath, isPackaged }) {
  if (process.platform !== 'win32') {
    throw new Error('Tính năng khởi động cùng Windows chỉ hỗ trợ hệ điều hành Windows.');
  }
  const cleanExe = String(exePath || '').replace(/'/g, "''");
  const cleanApp = String(appPath || '').replace(/[\\/]+$/, '').replace(/'/g, "''");
  const args = isPackaged ? '--minimized' : `"${cleanApp}" --minimized`;
  const cleanArgs = args.replace(/'/g, "''");

  const ps = `
    $action = New-ScheduledTaskAction -Execute '${cleanExe}' -Argument '${cleanArgs}' -WorkingDirectory '${cleanApp}'
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\\$env:USERNAME" -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0) -StartWhenAvailable
    Register-ScheduledTask -TaskName '${TASK_NAME}' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
  `;
  await runPs(ps, 15000);
  return true;
}

async function disableAutoStart() {
  if (process.platform !== 'win32') return true;
  return new Promise((resolve) => {
    execFile('schtasks', ['/Delete', '/TN', TASK_NAME, '/F'], { windowsHide: true, timeout: 5000 }, () => {
      resolve(true);
    });
  });
}

module.exports = {
  TASK_NAME,
  isAutoStartEnabled,
  enableAutoStart,
  disableAutoStart,
};
