$ErrorActionPreference = "Stop"
$repo = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$appExe = Join-Path $repo "dist\Sentinel\Sentinel.exe"
$script = Join-Path $PSScriptRoot "sentinel_setup.iss"
$output = Join-Path $repo "dist\Sentinel-Setup-x64.exe"

if (-not (Test-Path -LiteralPath $appExe)) {
    throw "PyInstaller app missing at $appExe. Run scripts\build_executable.bat first."
}

$iscc = (Get-Command ISCC.exe -ErrorAction SilentlyContinue).Source
if (-not $iscc) {
    $programFilesX86 = [Environment]::GetFolderPath("ProgramFilesX86")
    $programFiles = [Environment]::GetFolderPath("ProgramFiles")
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"),
        (Join-Path $programFilesX86 "Inno Setup 6\ISCC.exe"),
        (Join-Path $programFiles "Inno Setup 6\ISCC.exe")
    )
    $iscc = $candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
}
if (-not $iscc) {
    throw "Inno Setup 6 compiler (ISCC.exe) not found. Install Inno Setup 6, then rerun this script."
}

& $iscc /Qp $script
if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed with exit code $LASTEXITCODE." }
if (-not (Test-Path -LiteralPath $output)) { throw "Installer was not generated at $output." }
Get-Item -LiteralPath $output | Select-Object FullName, Length
