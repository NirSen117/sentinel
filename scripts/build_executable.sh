#!/usr/bin/env bash
# Builds a standalone Linux executable bundle at dist/Sentinel/Sentinel using PyInstaller.
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

if [[ ! -x "$ROOT_DIR/.venv/bin/python" ]]; then
  "$ROOT_DIR/start_local.sh" --install-only
fi

VENV_PY="$ROOT_DIR/.venv/bin/python"
echo "Installing optional desktop tray dependencies..."
"$VENV_PY" -m pip install -r requirements-desktop.txt || echo "Optional tray dependencies skipped."

echo "Ensuring brand icons exist..."
"$VENV_PY" "$ROOT_DIR/scripts/generate_icons.py"

if ! "$VENV_PY" -m pip show pyinstaller >/dev/null 2>&1; then
  echo "Installing PyInstaller..."
  "$VENV_PY" -m pip install pyinstaller
fi

echo "Building Linux executable bundle (dist/Sentinel/Sentinel)..."
"$VENV_PY" -m PyInstaller --noconfirm --clean "$ROOT_DIR/Sentinel.spec"

chmod +x "$ROOT_DIR/dist/Sentinel/Sentinel"
ln -sf Sentinel "$ROOT_DIR/dist/Sentinel/sentinel-cli"
echo
echo "Build complete: $ROOT_DIR/dist/Sentinel/Sentinel"
echo "Desktop mode: ./dist/Sentinel/Sentinel --mode desktop"
echo "Server mode:  ./dist/Sentinel/Sentinel --mode server --host 0.0.0.0"
echo "CLI scan:     ./dist/Sentinel/Sentinel host-scan"
