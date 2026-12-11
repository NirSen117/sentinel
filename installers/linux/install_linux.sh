#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
PACKAGE="$REPO_DIR/dist/sentinel_1.2.7_amd64.deb"
if [[ ! -f "$PACKAGE" ]]; then
  echo "The Debian package is not present. Build it on Linux with installers/linux/build_deb.sh first." >&2
  exit 2
fi
if [[ "$EUID" -eq 0 ]]; then
  apt install "$PACKAGE"
else
  sudo apt install "$PACKAGE"
fi
echo "Installed. For headless capture, edit /etc/sentinel/config.json, then enable sentinel.service."
