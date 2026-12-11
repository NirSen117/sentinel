#!/usr/bin/env bash
# Build a source-installed Debian package for the native/headless V1.1 engine.
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
PKG_NAME="sentinel"
PKG_VERSION="1.2.7"
ARCH="$(dpkg --print-architecture)"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "Build this package on a Linux runner; cross-building from Windows is unsupported." >&2
  exit 2
fi
if [[ "$ARCH" != "amd64" ]]; then
  echo "Expected amd64, detected $ARCH." >&2
  exit 2
fi
command -v dpkg-deb >/dev/null || { echo "Install dpkg-dev before building." >&2; exit 2; }
[[ -d "$REPO_DIR/sentinel" ]] || { echo "Sentinel source package is missing." >&2; exit 2; }

BUILD_ROOT="$REPO_DIR/build/deb_${PKG_NAME}_${PKG_VERSION}_${ARCH}"
EXPECTED_PREFIX="$REPO_DIR/build/deb_${PKG_NAME}_"
[[ "$BUILD_ROOT" == "$EXPECTED_PREFIX"* ]] || { echo "Refusing unsafe staging path: $BUILD_ROOT" >&2; exit 2; }
rm -rf -- "$BUILD_ROOT"
mkdir -p "$BUILD_ROOT/DEBIAN" \
         "$BUILD_ROOT/opt/sentinel" \
         "$BUILD_ROOT/usr/bin" \
         "$BUILD_ROOT/usr/share/applications" \
         "$BUILD_ROOT/usr/share/icons/hicolor/scalable/apps" \
         "$BUILD_ROOT/usr/share/doc/sentinel" \
         "$BUILD_ROOT/etc/sentinel" \
         "$BUILD_ROOT/lib/systemd/system"

cp -a "$REPO_DIR/sentinel" "$BUILD_ROOT/opt/sentinel/"
cp "$REPO_DIR/models/nids/manifest.template.json" "$BUILD_ROOT/usr/share/doc/sentinel/nids-manifest.template.json"
cp "$REPO_DIR/models/endpoint_malware/manifest.template.json" "$BUILD_ROOT/usr/share/doc/sentinel/endpoint-manifest.template.json"
cp "$REPO_DIR/installers/linux/default-config.json" "$BUILD_ROOT/etc/sentinel/config.json"
cp "$SCRIPT_DIR/sentinel.svg" "$BUILD_ROOT/usr/share/icons/hicolor/scalable/apps/sentinel.svg"
cp "$REPO_DIR/README.md" "$BUILD_ROOT/usr/share/doc/sentinel/README.md"
cp "$REPO_DIR/INSTALLER_STATUS.md" "$BUILD_ROOT/usr/share/doc/sentinel/INSTALLER_STATUS.md"

cat > "$BUILD_ROOT/usr/bin/sentinel" <<'EOF'
#!/usr/bin/env bash
export PYTHONPATH="/opt/sentinel${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -m sentinel "$@"
EOF
chmod 0755 "$BUILD_ROOT/usr/bin/sentinel"
sed "s|__EXEC__|/usr/bin/sentinel|g" "$SCRIPT_DIR/sentinel.desktop" > "$BUILD_ROOT/usr/share/applications/sentinel.desktop"

cat > "$BUILD_ROOT/DEBIAN/control" <<EOF
Package: $PKG_NAME
Version: $PKG_VERSION
Section: net
Priority: optional
Architecture: $ARCH
Maintainer: Sentinel Modular Project
Depends: python3 (>= 3.11), python3-scapy, python3-psutil, python3-tk, python3-joblib, python3-numpy
Description: Sentinel V1.2.7 modular live network threat monitor
 Native desktop and headless packet-to-flow monitoring with local event storage,
 bounded behavioral rules, and concept-drift monitoring.
EOF

cat > "$BUILD_ROOT/DEBIAN/conffiles" <<'EOF'
/etc/sentinel/config.json
EOF

cat > "$BUILD_ROOT/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -e
if ! getent group sentinel >/dev/null; then addgroup --system sentinel; fi
if ! id -u sentinel >/dev/null 2>&1; then
  adduser --system --ingroup sentinel --home /var/lib/sentinel --no-create-home --disabled-login sentinel
fi
install -d -o sentinel -g sentinel -m 0750 /var/lib/sentinel
systemctl daemon-reload >/dev/null 2>&1 || true
EOF
chmod 0755 "$BUILD_ROOT/DEBIAN/postinst"

cat > "$BUILD_ROOT/DEBIAN/prerm" <<'EOF'
#!/usr/bin/env bash
set -e
if [ "${1:-}" = remove ]; then
  systemctl disable --now sentinel.service >/dev/null 2>&1 || true
fi
EOF
chmod 0755 "$BUILD_ROOT/DEBIAN/prerm"

cat > "$BUILD_ROOT/DEBIAN/postrm" <<'EOF'
#!/usr/bin/env bash
set -e
systemctl daemon-reload >/dev/null 2>&1 || true
EOF
chmod 0755 "$BUILD_ROOT/DEBIAN/postrm"

cp "$SCRIPT_DIR/sentinel.service" "$BUILD_ROOT/lib/systemd/system/sentinel.service"
chmod 0644 "$BUILD_ROOT/lib/systemd/system/sentinel.service"

OUT="$REPO_DIR/dist/${PKG_NAME}_${PKG_VERSION}_${ARCH}.deb"
mkdir -p "$REPO_DIR/dist"
dpkg-deb --root-owner-group --build "$BUILD_ROOT" "$OUT"
dpkg-deb --info "$OUT"
echo "Built package (installation on target Linux releases remains unverified): $OUT"
