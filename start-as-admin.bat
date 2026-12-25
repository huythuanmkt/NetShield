@echo off
chcp 65001 >nul
setlocal EnableExtensions

set "APP_DIR=%~dp0"
if "%APP_DIR:~-1%"=="\" set "APP_DIR=%APP_DIR:~0,-1%"
cd /d "%APP_DIR%"

set "ELECTRON_EXE=%APP_DIR%\node_modules\electron\dist\electron.exe"

if not exist "%ELECTRON_EXE%" (
    echo Chua cai dat thu vien Electron. Dang chay npm install...
    call npm.cmd install --no-audit --no-fund
    if not exist "%ELECTRON_EXE%" (
        echo Loi: Khong tim thay "%ELECTRON_EXE%".
        pause
        exit /b 1
    )
)

:: Kiem tra xem da co quyen Administrator chua
net session >nul 2>&1
if %errorlevel% equ 0 (
    start "" /D "%APP_DIR%" "%ELECTRON_EXE%" "%APP_DIR%"
    exit /b 0
)

:: Chua co quyen Admin: yeu cau UAC va truyen duong dan tuyet doi khong dau \ cuoi
echo Dang yeu cau quyen Quan tri (Administrator) de khoi dong NetShield DNS...
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "try { $q = [char]34; Start-Process -FilePath $env:ELECTRON_EXE -ArgumentList ($q + $env:APP_DIR + $q) -WorkingDirectory $env:APP_DIR -Verb RunAs } catch { Write-Error $_.Exception.Message; exit 1 }"
if %errorlevel% neq 0 (
    echo.
    echo Khong the khoi chay voi quyen Administrator (hoac ban da huy hop thoai UAC).
    pause
    exit /b 1
)

endlocal
exit /b 0
