@echo off
setlocal
set "APP=%~dp0dist\Sentinel\Sentinel.exe"
if not exist "%APP%" (
  echo Sentinel has not been built yet. Run scripts\build_executable.bat first.
  exit /b 1
)
start "Sentinel" "%APP%"
