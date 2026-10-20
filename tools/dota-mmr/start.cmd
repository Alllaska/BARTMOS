@echo off
chcp 65001 >nul
cd /d "%~dp0"
python -X utf8 mmr.py doctor
if errorlevel 1 (
  echo.
  echo Установите Dota 2 Workshop Tools через свойства Dota в Steam.
  echo Затем запустите этот файл ещё раз.
  pause
  exit /b 1
)
if not exist "dist\minify\Minify.exe" (
  echo Minify не найден. См. README.md: установка и подготовка Minify.
  pause
  exit /b 1
)
python -X utf8 mmr.py install --minify "dist\minify"
if errorlevel 1 (
  pause
  exit /b 1
)
echo В Minify включите только Show MMR и нажмите Patch.
echo Затем задайте параметры запуска Dota, которые покажет Minify.
echo Для игры с автоматическим TXT-экспортом используйте play.cmd.
start "" /d "%~dp0dist\minify" "%~dp0dist\minify\Minify.exe"
