#!/usr/bin/env bash
# Sentinel all-in-one installer and launcher for Linux/macOS.
# Installs platform, explainability, live-telemetry, and test requirements,
# then launches the Streamlit UI (or supports --install-only / --test / --api).
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN=""
for candidate in python3.12 python3.11 python3.10 python3 python; do
  if command -v "$candidate" >/dev/null 2>&1; then
    if "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)' >/dev/null 2>&1; then
      PYTHON_BIN="$(command -v "$candidate")"
      break
    fi
  fi
done

if [[ -z "$PYTHON_BIN" ]]; then
  echo "ERROR: Python 3.10 or newer was not found. Install Python 3.11/3.12 and rerun this script."
  exit 1
fi

PY_VERSION="$("$PYTHON_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
echo "Using Python $PY_VERSION ($PYTHON_BIN)"

if [[ ! -x ".venv/bin/python" ]]; then
  echo "Creating virtual environment in .venv ..."
  "$PYTHON_BIN" -m venv .venv
fi

VENV_PYTHON="$ROOT_DIR/.venv/bin/python"
echo "Upgrading pip, setuptools, and wheel..."
"$VENV_PYTHON" -m pip install --upgrade pip setuptools wheel

echo "Installing Sentinel platform requirements..."
"$VENV_PYTHON" -m pip install -r requirements-platform.txt

echo "Installing SHAP explainability requirements..."
"$VENV_PYTHON" -m pip install -r requirements-explainability.txt

echo "Installing live telemetry requirements..."
"$VENV_PYTHON" -m pip install -r requirements-live.txt

echo "Installing pytest for verification..."
"$VENV_PYTHON" -m pip install pytest

echo "Installing optional desktop tray support..."
"$VENV_PYTHON" -m pip install -r requirements-desktop.txt >/dev/null 2>&1 || true

case "${1:-}" in
  --install-only)
    echo
    echo "All Sentinel requirements installed successfully into .venv."
    exit 0
    ;;
  --test)
    echo
    echo "Running syntax check and contract tests..."
    "$VENV_PYTHON" -m compileall -q app.py api.py src scripts
    "$VENV_PYTHON" -m pytest -q
    exit 0
    ;;
  --api)
    echo
    echo "Starting Sentinel REST API at http://127.0.0.1:8000"
    exec "$VENV_PYTHON" scripts/sentinel_launcher.py --mode api
    ;;
  --server)
    echo
    echo "Starting Sentinel Server mode (UI :8501 + API :8000 + Background Watch Scanner)"
    exec "$VENV_PYTHON" scripts/sentinel_launcher.py --mode server
    ;;
  --agent)
    echo
    echo "Starting Sentinel Watch-Folder Scanner Agent..."
    exec "$VENV_PYTHON" scripts/sentinel_launcher.py --mode agent
    ;;
  *)
    echo
    echo "Starting Sentinel Desktop App at http://127.0.0.1:8501"
    exec "$VENV_PYTHON" scripts/sentinel_launcher.py --mode desktop
    ;;
esac
