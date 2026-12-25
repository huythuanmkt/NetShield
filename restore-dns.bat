@echo off
chcp 65001 >nul
setlocal EnableExtensions

set "SCRIPT_PATH=%~f0"

:: Check Administrator privileges
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Dang yeu cau quyen Quan tri (Administrator) de khoi phuc DNS goc cua Windows...
    powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "try { Start-Process -FilePath $env:SCRIPT_PATH -Verb RunAs } catch { exit 1 }"
    exit /b
)

echo Dang khoi phuc DNS tu dong (DHCP) cho cac card mang dang tro ve 127.0.0.1...
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ProgressPreference = 'SilentlyContinue'; " ^
  "$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }; " ^
  "foreach ($a in $adapters) { " ^
  "  $d4 = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses); " ^
  "  $d6 = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses); " ^
  "  if (($d4 -contains '127.0.0.1') -or ($d6 -contains '::1')) { " ^
  "    Write-Host (' -> Khoi phuc DNS tren: ' + $a.Name); " ^
  "    Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue; " ^
  "  } " ^
  "}; " ^
  "Get-NetFirewallRule -DisplayName 'NetShield DNS*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue; " ^
  "ipconfig /flushdns | Out-Null; " ^
  "Write-Host 'Hoan tat khoi phuc DNS va Firewall!' -ForegroundColor Green"

pause
endlocal
