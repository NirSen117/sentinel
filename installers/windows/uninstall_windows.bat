@echo off
setlocal
REM Uninstalls Sentinel Desktop and/or Server installations on Windows.
REM Pass --purge to also remove state/alert databases under %LOCALAPPDATA%\Sentinel and %ProgramData%\Sentinel.

set "PURGE=0"
if /I "%~1"=="--purge" set "PURGE=1"

taskkill /F /IM Sentinel.exe >nul 2>nul
taskkill /F /IM sentinel-cli.exe >nul 2>nul
schtasks /End /TN "SentinelServer" >nul 2>nul
schtasks /Delete /TN "SentinelServer" /F >nul 2>nul
netsh advfirewall firewall delete rule name="Sentinel UI 8501" >nul 2>nul
netsh advfirewall firewall delete rule name="Sentinel API 8000" >nul 2>nul

del /F /Q "%USERPROFILE%\Desktop\Sentinel Cyber Defence.lnk" >nul 2>nul
del /F /Q "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Sentinel Cyber Defence.lnk" >nul 2>nul

if exist "%LOCALAPPDATA%\Programs\Sentinel" rmdir /S /Q "%LOCALAPPDATA%\Programs\Sentinel"
if exist "%ProgramFiles%\Sentinel" rmdir /S /Q "%ProgramFiles%\Sentinel"

if "%PURGE%"=="1" (
  if exist "%LOCALAPPDATA%\Sentinel" rmdir /S /Q "%LOCALAPPDATA%\Sentinel"
  if exist "%ProgramData%\Sentinel" rmdir /S /Q "%ProgramData%\Sentinel"
  echo Removed Sentinel application and runtime data.
) else (
  echo Removed Sentinel application. Runtime alerts/logs preserved unless --purge is passed.
)
exit /b 0
