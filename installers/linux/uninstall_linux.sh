#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "$EUID" -eq 0 ]]; then
  apt remove sentinel
else
  sudo apt remove sentinel
fi
echo "Sentinel was removed. Runtime alerts under /var/lib/sentinel are preserved."
