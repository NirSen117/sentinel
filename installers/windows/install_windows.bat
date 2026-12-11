@echo off
setlocal EnableDelayedExpansion
REM Sentinel Windows Installer (Desktop PC or Windows Server)
REM Usage:
REM   install_windows.bat [--desktop | --server] [--build-exe] [--lan] [--api-key <token>]

cd /d "%~dp0\..\.."
set "REPO_DIR=%CD%"
set "MODE="
set "BUILD_EXE=0"
set "BIND_HOST=127.0.0.1"
set "API_KEY="

:parse_args
if "%~1"=="" goto :args_done
if /I "%~1"=="--desktop" ( set "MODE=desktop" & shift & goto :parse_args )
if /I "%~1"=="--server" ( set "MODE=server" & shift & goto :parse_args )
if /I "%~1"=="--build-exe" ( set "BUILD_EXE=1" & shift & goto :parse_args )
if /I "%~1"=="--lan" ( set "BIND_HOST=0.0.0.0" & shift & goto :parse_args )
if /I "%~1"=="--api-key" ( set "API_KEY=%~2" & shift & shift & goto :parse_args )
echo Unknown option: %~1
exit /b 1
:args_done

if "%MODE%"=="" (
  echo ============================================================
  echo   Sentinel Cyber Defence - Windows Installer
  echo ============================================================
  echo   1^) Desktop Application ^(User install + Shortcuts + Tray^)
  echo   2^) Server Daemon       ^(System install + Startup service^)
  set /p CHOICE="Choose installation type [1/2]: "
  if "!CHOICE!"=="2" (
    set "MODE=server"
  ) else (
    set "MODE=desktop"
  )
)

if "%BUILD_EXE%"=="1" (
  call "%REPO_DIR%\scripts\build_executable.bat"
  if errorlevel 1 goto :error
)

if /I "%MODE%"=="desktop" goto :install_desktop
if /I "%MODE%"=="server" goto :install_server
goto :error

:install_desktop
set "INSTALL_DIR=%LOCALAPPDATA%\Programs\Sentinel"
set "DATA_DIR=%LOCALAPPDATA%\Sentinel"
echo.
echo Installing Sentinel Desktop to "%INSTALL_DIR%" ...
if exist "%REPO_DIR%\dist\Sentinel\Sentinel.exe" (
  robocopy "%REPO_DIR%\dist\Sentinel" "%INSTALL_DIR%" /E /NFL /NDL /NJH /NJS /NC /NS >nul
  if errorlevel 8 goto :error
  set "HAS_EXE=1"
) else (
  call "%REPO_DIR%\start_local.bat" --install-only
  if errorlevel 1 goto :error
  "%REPO_DIR%\.venv\Scripts\python.exe" -m pip install -r "%REPO_DIR%\requirements-desktop.txt" >nul 2>nul
  "%REPO_DIR%\.venv\Scripts\python.exe" "%REPO_DIR%\scripts\generate_icons.py" >nul 2>nul
  robocopy "%REPO_DIR%" "%INSTALL_DIR%" /E /XD .git .pytest_cache dist build __pycache__ /NFL /NDL /NJH /NJS /NC /NS >nul
  if errorlevel 8 goto :error
  set "HAS_EXE=0"
)

mkdir "%DATA_DIR%" >nul 2>nul
if "%HAS_EXE%"=="1" (
  set "SC_TARGET=%INSTALL_DIR%\Sentinel.exe"
  set "SC_ARGS=--mode desktop"
  set "SC_ICON=%INSTALL_DIR%\Sentinel.exe,0"
  (
    echo @echo off
    echo set "SENTINEL_DATA_DIR=%DATA_DIR%"
    echo "%INSTALL_DIR%\sentinel-cli.exe" %%*
  ) > "%INSTALL_DIR%\sentinel.bat"
) else (
  (
    echo @echo off
    echo set "SENTINEL_DATA_DIR=%DATA_DIR%"
    echo start "" /B "%INSTALL_DIR%\.venv\Scripts\pythonw.exe" "%INSTALL_DIR%\scripts\sentinel_launcher.py" --mode desktop %%*
  ) > "%INSTALL_DIR%\SentinelDesktop.bat"
  (
    echo @echo off
    echo set "SENTINEL_DATA_DIR=%DATA_DIR%"
    echo "%INSTALL_DIR%\.venv\Scripts\python.exe" "%INSTALL_DIR%\scripts\sentinel_launcher.py" %%*
  ) > "%INSTALL_DIR%\sentinel.bat"
  set "SC_TARGET=%INSTALL_DIR%\SentinelDesktop.bat"
  set "SC_ARGS="
  set "SC_ICON=%INSTALL_DIR%\assets\sentinel.ico"
)

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ws = New-Object -ComObject WScript.Shell; " ^
  "$links = @([Environment]::GetFolderPath('Desktop') + '\Sentinel Cyber Defence.lnk', [Environment]::GetFolderPath('Programs') + '\Sentinel Cyber Defence.lnk'); " ^
  "foreach ($l in $links) { $s = $ws.CreateShortcut($l); $s.TargetPath = '%SC_TARGET%'; if ('%SC_ARGS%' -ne '') { $s.Arguments = '%SC_ARGS%' }; $s.WorkingDirectory = '%INSTALL_DIR%'; $s.IconLocation = '%SC_ICON%'; $s.Description = 'Sentinel Cyber Defence Desktop App'; $s.Save() }; " ^
  "$uPath = [Environment]::GetEnvironmentVariable('Path', 'User'); if ($uPath -notlike '*%INSTALL_DIR%*') { [Environment]::SetEnvironmentVariable('Path', ($uPath.TrimEnd(';') + ';%INSTALL_DIR%'), 'User') }"
if errorlevel 1 goto :error

echo.
echo Sentinel Desktop installed successfully!
echo App folder: %INSTALL_DIR%
echo Data/logs:  %DATA_DIR%
echo Shortcuts created on Desktop and Start Menu.
echo CLI available in new terminals via: sentinel status / sentinel-cli status
exit /b 0

:install_server
net session >nul 2>nul
if errorlevel 1 (
  echo ERROR: Server installation requires Administrator privileges.
  echo Right-click install_windows.bat and choose "Run as administrator".
  pause
  exit /b 1
)

set "INSTALL_DIR=%ProgramFiles%\Sentinel"
set "DATA_DIR=%ProgramData%\Sentinel"
echo.
echo Installing Sentinel Server to "%INSTALL_DIR%" ...
if exist "%REPO_DIR%\dist\Sentinel\Sentinel.exe" (
  robocopy "%REPO_DIR%\dist\Sentinel" "%INSTALL_DIR%" /E /NFL /NDL /NJH /NJS /NC /NS >nul
  if errorlevel 8 goto :error
  set "SRV_CMD=\"%INSTALL_DIR%\Sentinel.exe\" --mode server --host %BIND_HOST% --port 8501 --api-port 8000"
  set "CLI_BIN=\"%INSTALL_DIR%\sentinel-cli.exe\""
) else (
  call "%REPO_DIR%\start_local.bat" --install-only
  if errorlevel 1 goto :error
  robocopy "%REPO_DIR%" "%INSTALL_DIR%" /E /XD .git .pytest_cache dist build __pycache__ /NFL /NDL /NJH /NJS /NC /NS >nul
  if errorlevel 8 goto :error
  set "SRV_CMD=\"%INSTALL_DIR%\.venv\Scripts\python.exe\" \"%INSTALL_DIR%\scripts\sentinel_launcher.py\" --mode server --host %BIND_HOST% --port 8501 --api-port 8000"
  set "CLI_BIN=\"%INSTALL_DIR%\.venv\Scripts\python.exe\" \"%INSTALL_DIR%\scripts\sentinel_launcher.py\""
)

mkdir "%DATA_DIR%" >nul 2>nul
(
  echo @echo off
  echo set "SENTINEL_DATA_DIR=%DATA_DIR%"
  echo set "SENTINEL_SERVICE=1"
  if not "%API_KEY%"=="" echo set "SENTINEL_API_KEY=%API_KEY%"
  echo !SRV_CMD!
) > "%INSTALL_DIR%\SentinelServer.bat"

(
  echo @echo off
  echo set "SENTINEL_DATA_DIR=%DATA_DIR%"
  echo set "SENTINEL_SERVICE=1"
  echo !CLI_BIN! %%*
) > "%INSTALL_DIR%\sentinel.bat"

(
  echo @echo off
  echo if /I "%%~1"=="start" schtasks /Run /TN "SentinelServer"
  echo if /I "%%~1"=="stop" schtasks /End /TN "SentinelServer"
  echo if /I "%%~1"=="status" schtasks /Query /TN "SentinelServer" /V /FO LIST
) > "%INSTALL_DIR%\sentinel-service.bat"

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$sPath = [Environment]::GetEnvironmentVariable('Path', 'Machine'); if ($sPath -notlike '*%INSTALL_DIR%*') { [Environment]::SetEnvironmentVariable('Path', ($sPath.TrimEnd(';') + ';%INSTALL_DIR%'), 'Machine') }" >nul 2>nul

schtasks /Delete /TN "SentinelServer" /F >nul 2>nul
schtasks /Create /TN "SentinelServer" /SC ONSTART /RU SYSTEM /RL HIGHEST /TR "\"%INSTALL_DIR%\SentinelServer.bat\"" /F
if errorlevel 1 goto :error
schtasks /Run /TN "SentinelServer" >nul 2>nul

if /I "%BIND_HOST%"=="0.0.0.0" (
  netsh advfirewall firewall delete rule name="Sentinel UI 8501" >nul 2>nul
  netsh advfirewall firewall add rule name="Sentinel UI 8501" dir=in action=allow protocol=TCP localport=8501 >nul 2>nul
  netsh advfirewall firewall delete rule name="Sentinel API 8000" >nul 2>nul
  netsh advfirewall firewall add rule name="Sentinel API 8000" dir=in action=allow protocol=TCP localport=8000 >nul 2>nul
)

echo.
echo Sentinel Server installed and started via startup task "SentinelServer"!
echo App folder:  %INSTALL_DIR%
echo Data/logs:   %DATA_DIR%
echo UI:          http://%BIND_HOST%:8501
echo API:         http://%BIND_HOST%:8000
echo Service cmd: sentinel-service status ^| start ^| stop
exit /b 0

:error
echo.
echo ERROR: Windows installation failed.
exit /b 1
