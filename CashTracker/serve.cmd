@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
set "PORT=8080"

echo CashTracker
echo   этот компьютер: http://localhost:%PORT%

set "LANIP="
for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "(Get-NetIPAddress -AddressFamily IPv4 ^| Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } ^| Sort-Object InterfaceMetric ^| Select-Object -First 1 -ExpandProperty IPAddress" 2^>nul`) do set "LANIP=%%i"
if defined LANIP echo   телефон в Wi-Fi: http://%LANIP%:%PORT%
echo.

where python >nul 2>nul
if not errorlevel 1 goto use_python

where node >nul 2>nul
if not errorlevel 1 goto use_node

echo Не найден ни Python, ни Node.js.
echo Установите Node.js с https://nodejs.org или Python с https://python.org
pause
exit /b 1

:use_python
python -m http.server %PORT% --bind 0.0.0.0
goto done

:use_node
node serve.js
goto done

:done
echo.
echo Сервер остановлен.
pause
