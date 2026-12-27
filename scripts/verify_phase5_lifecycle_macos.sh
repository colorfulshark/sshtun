#!/usr/bin/env bash
set -euo pipefail

# Phase 5 macOS Universal2 Lifecycle Regression:
# Verifies Clean Bare-Metal Install (V1) -> Upgrade Overwrite (V1 -> V2) -> Complete Uninstall
# using the generated Universal2 .pkg installer (with user TOML config preservation check).

VERSION="${1:-0.1.0}"
UPGRADE_VERSION="${2:-0.1.1}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${SSHTUN_DIST_DIR:-${REPO_ROOT}/dist}"
PKG_V1="${DIST_DIR}/sshtun-${VERSION}-macos-universal2.pkg"
APP_BUNDLE_SRC="${DIST_DIR}/SSHTun.app"

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: verify_phase5_lifecycle_macos.sh must run on macOS" >&2
    exit 1
fi
if [[ ! -f "${PKG_V1}" || ! -d "${APP_BUNDLE_SRC}" ]]; then
    echo "error: missing ${PKG_V1} or ${APP_BUNDLE_SRC} (run scripts/build_phase4_macos.sh first)" >&2
    exit 1
fi

TMP_DIR="$(mktemp -d /tmp/sshtun-mac-lifecycle.XXXXXX)"
USER_CFG_DIR="${HOME}/Library/Application Support/sshtun"
USER_CFG_FILE="${USER_CFG_DIR}/config.toml"
BACKUP_CFG=""

cleanup() {
    sudo rm -rf /Applications/SSHTun.app /usr/local/bin/sshtun 2>/dev/null || true
    sudo pkgutil --forget io.github.sshtun.SSHTun >/dev/null 2>&1 || true
    if [[ -n "${BACKUP_CFG}" && -f "${BACKUP_CFG}" ]]; then
        mkdir -p "${USER_CFG_DIR}"
        mv "${BACKUP_CFG}" "${USER_CFG_FILE}"
    fi
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

# Backup any existing user config so we don't touch developer state
if [[ -f "${USER_CFG_FILE}" ]]; then
    BACKUP_CFG="${TMP_DIR}/config.toml.backup"
    cp "${USER_CFG_FILE}" "${BACKUP_CFG}"
fi

echo "==> [1/4] Preparing synthetic upgrade package (${UPGRADE_VERSION}) in temp dir..."
PKG_V2_ROOT="${TMP_DIR}/pkg-v2-root"
APP_V2="${PKG_V2_ROOT}/SSHTun.app"
PKG_V2_PLIST="${TMP_DIR}/components-v2.plist"
PKG_V2="${TMP_DIR}/sshtun-${UPGRADE_VERSION}-macos-universal2.pkg"
mkdir -p "${PKG_V2_ROOT}"
cp -R "${APP_BUNDLE_SRC}" "${APP_V2}"
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString ${UPGRADE_VERSION}" "${APP_V2}/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion ${UPGRADE_VERSION}" "${APP_V2}/Contents/Info.plist"
codesign --force --sign - --entitlements "${REPO_ROOT}/packaging/macos/SSHTun.entitlements" "${APP_V2}" >/dev/null
pkgbuild --analyze --root "${PKG_V2_ROOT}" "${PKG_V2_PLIST}" >/dev/null
/usr/libexec/PlistBuddy -c "Set :0:BundleIsRelocatable false" "${PKG_V2_PLIST}"
pkgbuild \
    --root "${PKG_V2_ROOT}" \
    --component-plist "${PKG_V2_PLIST}" \
    --install-location /Applications \
    --scripts "${REPO_ROOT}/packaging/macos/pkg-scripts" \
    --identifier io.github.sshtun.SSHTun \
    --version "${UPGRADE_VERSION}" \
    "${PKG_V2}" >/dev/null

echo "==> [2/4] Clean bare-metal install of V1 (${VERSION})..."
sudo rm -rf /Applications/SSHTun.app /usr/local/bin/sshtun
sudo pkgutil --forget io.github.sshtun.SSHTun >/dev/null 2>&1 || true
sudo installer -pkg "${PKG_V1}" -target /

INSTALLED_V1="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' /Applications/SSHTun.app/Contents/Info.plist)"
test "${INSTALLED_V1}" = "${VERSION}"
test -L /usr/local/bin/sshtun
lipo -info /Applications/SSHTun.app/Contents/MacOS/SSHTunApp | grep -q "arm64"
lipo -info /Applications/SSHTun.app/Contents/MacOS/SSHTunApp | grep -q "x86_64"
lipo -info /Applications/SSHTun.app/Contents/MacOS/sshtun | grep -q "arm64"
lipo -info /Applications/SSHTun.app/Contents/MacOS/sshtun | grep -q "x86_64"
/usr/local/bin/sshtun --version >/dev/null

# Verify Universal2 execution on both native arm64 and Rosetta x86_64 (when available)
if [[ "$(uname -m)" == "arm64" ]] && /usr/bin/arch -x86_64 /usr/bin/true 2>/dev/null; then
    /usr/bin/arch -x86_64 /usr/local/bin/sshtun --version >/dev/null
    echo "  [OK] Verified both native arm64 and Rosetta x86_64 execution of Universal2 CLI"
fi

# Seed user config to assert upgrade preserves user data
mkdir -p "${USER_CFG_DIR}"
cat > "${USER_CFG_FILE}" <<'EOF'
version = 1
[[hosts]]
id = "macos-upgrade-sentinel"
hostname = "203.0.113.88"
port = 22
username = "ops"
[hosts.auth]
type = "agent"
EOF
echo "  [OK] Clean V1 install verified (App=${INSTALLED_V1}, /usr/local/bin/sshtun symlink active)"

echo "==> [3/4] Upgrade overwrite (${VERSION} -> ${UPGRADE_VERSION})..."
sudo installer -pkg "${PKG_V2}" -target /

INSTALLED_V2="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' /Applications/SSHTun.app/Contents/Info.plist)"
test "${INSTALLED_V2}" = "${UPGRADE_VERSION}"
pkgutil --pkg-info io.github.sshtun.SSHTun | grep -q "version: ${UPGRADE_VERSION}"
grep -q "macos-upgrade-sentinel" "${USER_CFG_FILE}"
/usr/local/bin/sshtun --version >/dev/null
echo "  [OK] Upgrade to ${UPGRADE_VERSION} verified and user config preserved"

echo "==> [4/4] Complete uninstall & leftover verification..."
sudo rm -rf /Applications/SSHTun.app /usr/local/bin/sshtun
sudo pkgutil --forget io.github.sshtun.SSHTun >/dev/null
test ! -e /Applications/SSHTun.app
test ! -e /usr/local/bin/sshtun
if pkgutil --pkg-info io.github.sshtun.SSHTun >/dev/null 2>&1; then
    echo "error: pkg receipt still present after uninstall" >&2
    exit 1
fi
echo "  [OK] Complete uninstall verified with zero application/CLI leftovers"
echo ""
echo "ALL PHASE 5 MACOS LIFECYCLE REGRESSIONS PASSED!"
