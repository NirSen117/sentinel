@echo off
setlocal
cd /d "%~dp0\.."
if errorlevel 1 exit /b 1

if not exist ".venv\Scripts\python.exe" (
  py -3.12 -m venv .venv
  if errorlevel 1 goto :error
)
set "VENV_PY=.venv\Scripts\python.exe"

echo Installing the native desktop build dependencies...
"%VENV_PY%" -m pip install --upgrade pip
if errorlevel 1 goto :error
"%VENV_PY%" -m pip install -r requirements-desktop.txt
if errorlevel 1 goto :error

echo Building Sentinel with PyInstaller...
"%VENV_PY%" -m PyInstaller --noconfirm --clean Sentinel.spec
if errorlevel 1 goto :error

if not exist "dist\Sentinel\Sentinel.exe" goto :error
dir /b "dist\Sentinel\_internal\python*.dll" >nul 2>nul
if errorlevel 1 goto :error

echo Checking bundled Python, ML, explainability, capture, and live-engine dependencies...
"dist\Sentinel\Sentinel.exe" --self-test
if errorlevel 1 goto :error

echo.
echo Build complete. Launch this file:
echo   %CD%\dist\Sentinel\Sentinel.exe
echo Distribute the complete dist\Sentinel folder.
echo Do NOT launch build\Sentinel\Sentinel.exe; it is an incomplete PyInstaller intermediate.
exit /b 0

:error
echo.
echo Build failed or the final distribution is missing its Python runtime DLL.
exit /b 1
