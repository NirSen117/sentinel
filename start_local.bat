@echo off
setlocal EnableDelayedExpansion
REM Sentinel all-in-one installer and launcher for Windows.
REM Installs platform, explainability, live-telemetry, and test requirements,
REM then launches the Sentinel Streamlit interface (or runs --install-only / --test / --api).

cd /d "%~dp0"
if errorlevel 1 (
  echo ERROR: Could not enter the Sentinel project directory.
  exit /b 1
)

set "PYTHON="
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>nul
  if not errorlevel 1 set "PYTHON=py -3"
)

if "%PYTHON%"=="" (
  for /f "delims=" %%P in ('where python 2^>nul') do (
    if "!PYTHON!"=="" (
      "%%P" -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>nul
      if not errorlevel 1 set "PYTHON=%%P"
    )
  )
)

if "%PYTHON%"=="" (
  echo ERROR: Python 3.10 or newer was not found on PATH ^(Windows Store stub is ignored^).
  echo Install Python 3.11 or 3.12 from https://www.python.org/downloads/ and check "Add python.exe to PATH".
  pause
  exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
  echo Creating virtual environment in .venv ...
  %PYTHON% -m venv .venv
  if errorlevel 1 goto :error
)

set "VENV_PY=.venv\Scripts\python.exe"
echo Upgrading pip, setuptools, and wheel...
"%VENV_PY%" -m pip install --upgrade pip setuptools wheel
if errorlevel 1 goto :error

echo Installing Sentinel platform requirements...
"%VENV_PY%" -m pip install -r requirements-platform.txt
if errorlevel 1 goto :error

echo Installing SHAP explainability requirements...
"%VENV_PY%" -m pip install -r requirements-explainability.txt
if errorlevel 1 goto :error

echo Installing live telemetry requirements...
"%VENV_PY%" -m pip install -r requirements-live.txt
if errorlevel 1 goto :error

echo Installing pytest for verification...
"%VENV_PY%" -m pip install pytest
if errorlevel 1 goto :error

echo Installing optional desktop tray support...
"%VENV_PY%" -m pip install -r requirements-desktop.txt >nul 2>nul

if /I "%~1"=="--install-only" (
  echo.
  echo All Sentinel requirements installed successfully into .venv.
  exit /b 0
)

if /I "%~1"=="--test" (
  echo.
  echo Running syntax check and contract tests...
  "%VENV_PY%" -m compileall -q app.py api.py src scripts
  if errorlevel 1 goto :error
  "%VENV_PY%" -m pytest -q
  if errorlevel 1 goto :error
  exit /b 0
)

if /I "%~1"=="--api" (
  echo.
  echo Starting Sentinel REST API at http://127.0.0.1:8000
  "%VENV_PY%" scripts\sentinel_launcher.py --mode api
  if errorlevel 1 goto :error
  exit /b 0
)

if /I "%~1"=="--server" (
  echo.
  echo Starting Sentinel Server mode ^(UI :8501 + API :8000 + Background Watch Scanner^)
  "%VENV_PY%" scripts\sentinel_launcher.py --mode server
  if errorlevel 1 goto :error
  exit /b 0
)

if /I "%~1"=="--agent" (
  echo.
  echo Starting Sentinel Watch-Folder Scanner Agent...
  "%VENV_PY%" scripts\sentinel_launcher.py --mode agent
  if errorlevel 1 goto :error
  exit /b 0
)

echo.
echo Starting Sentinel Desktop App at http://127.0.0.1:8501
"%VENV_PY%" scripts\sentinel_launcher.py --mode desktop
if errorlevel 1 goto :error
exit /b 0

:error
echo.
echo ERROR: Setup or launch failed. Review the message above.
pause
exit /b 1
