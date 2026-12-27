#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.1.0}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"
APP_BUNDLE="${DIST_DIR}/SSHTun.app"
DMG_PATH="${DIST_DIR}/sshtun-${VERSION}-macos-universal2.dmg"
PKG_PATH="${DIST_DIR}/sshtun-${VERSION}-macos-universal2.pkg"
SIGN_IDENTITY="${MACOS_SIGN_IDENTITY:--}"

cd "${REPO_ROOT}"
mkdir -p "${DIST_DIR}"

echo "==> [1/6] Ensuring Rust Darwin targets (aarch64-apple-darwin + x86_64-apple-darwin)..."
rustup target add aarch64-apple-darwin x86_64-apple-darwin >/dev/null

echo "==> [2/6] Building Rust sshtun Universal2 (arm64 + x86_64) release binary..."
cargo build --release --package sshtun-cli --target aarch64-apple-darwin
cargo build --release --package sshtun-cli --target x86_64-apple-darwin

UNIVERSAL_CLI="${DIST_DIR}/sshtun-universal2"
lipo -create \
    "${REPO_ROOT}/target/aarch64-apple-darwin/release/sshtun" \
    "${REPO_ROOT}/target/x86_64-apple-darwin/release/sshtun" \
    -output "${UNIVERSAL_CLI}"
chmod +x "${UNIVERSAL_CLI}"
lipo -info "${UNIVERSAL_CLI}"

echo "==> [3/6] Exporting IPC JSON Schema (single source of truth)..."
mkdir -p "${REPO_ROOT}/apps/macos/Schema"
"${UNIVERSAL_CLI}" schema --out "${REPO_ROOT}/apps/macos/Schema/ipc-schema.json"

echo "==> [4/6] Building SwiftUI + AppKit SSHTunApp Universal2 (arm64 + x86_64)..."
swift build --package-path "${REPO_ROOT}/apps/macos" -c release --arch arm64 --arch x86_64 --product SSHTunApp
SWIFT_UNIVERSAL_BIN=""
for candidate in \
    "${REPO_ROOT}/apps/macos/.build/apple/Products/Release/SSHTunApp" \
    "${REPO_ROOT}/apps/macos/.build/out/Products/Release/SSHTunApp"; do
    if [[ -x "${candidate}" ]]; then
        SWIFT_UNIVERSAL_BIN="${candidate}"
        break
    fi
done
if [[ -z "${SWIFT_UNIVERSAL_BIN}" ]]; then
    SWIFT_UNIVERSAL_BIN="$(find "${REPO_ROOT}/apps/macos/.build" -type f -name SSHTunApp -path '*/Products/Release/*' ! -path '*.dSYM/*' | head -n 1)"
fi
if [[ -z "${SWIFT_UNIVERSAL_BIN}" || ! -x "${SWIFT_UNIVERSAL_BIN}" ]]; then
    echo "error: unable to locate built Universal2 SSHTunApp binary" >&2
    exit 1
fi
SWIFT_LIPO="$(lipo -info "${SWIFT_UNIVERSAL_BIN}")"
echo "${SWIFT_LIPO}"
if [[ "${SWIFT_LIPO}" != *"arm64"* || "${SWIFT_LIPO}" != *"x86_64"* ]]; then
    echo "error: SSHTunApp is not Universal2 (arm64 + x86_64): ${SWIFT_LIPO}" >&2
    exit 1
fi

echo "==> [5/6] Assembling ${APP_BUNDLE} and signing..."
rm -rf "${APP_BUNDLE}"
mkdir -p "${APP_BUNDLE}/Contents/MacOS" "${APP_BUNDLE}/Contents/Resources"

sed "s/__VERSION__/${VERSION}/g" "${REPO_ROOT}/packaging/macos/Info.plist" > "${APP_BUNDLE}/Contents/Info.plist"
plutil -lint "${APP_BUNDLE}/Contents/Info.plist"

cp "${SWIFT_UNIVERSAL_BIN}" "${APP_BUNDLE}/Contents/MacOS/SSHTunApp"
cp "${UNIVERSAL_CLI}" "${APP_BUNDLE}/Contents/MacOS/sshtun"
chmod +x "${APP_BUNDLE}/Contents/MacOS/SSHTunApp" "${APP_BUNDLE}/Contents/MacOS/sshtun"
cp "${REPO_ROOT}/apps/macos/Schema/ipc-schema.json" "${APP_BUNDLE}/Contents/Resources/ipc-schema.json"

swift "${REPO_ROOT}/packaging/macos/generate_icns.swift" "${APP_BUNDLE}/Contents/Resources/AppIcon.icns"

if [[ "${SIGN_IDENTITY}" == "-" ]]; then
    codesign --force --sign - --entitlements "${REPO_ROOT}/packaging/macos/SSHTun.entitlements" "${APP_BUNDLE}/Contents/MacOS/sshtun"
    codesign --force --sign - --entitlements "${REPO_ROOT}/packaging/macos/SSHTun.entitlements" "${APP_BUNDLE}"
else
    codesign --force --timestamp --options runtime --sign "${SIGN_IDENTITY}" \
        --entitlements "${REPO_ROOT}/packaging/macos/SSHTun.entitlements" \
        "${APP_BUNDLE}/Contents/MacOS/sshtun"
    codesign --force --timestamp --options runtime --sign "${SIGN_IDENTITY}" \
        --entitlements "${REPO_ROOT}/packaging/macos/SSHTun.entitlements" \
        "${APP_BUNDLE}"
fi
codesign --verify --deep --strict --verbose=2 "${APP_BUNDLE}"

echo "==> [6/6] Packaging Universal2 .dmg and .pkg installers..."
rm -f "${DMG_PATH}" "${PKG_PATH}"

DMG_STAGE="$(mktemp -d /tmp/sshtun-dmg-stage.XXXXXX)"
trap 'rm -rf "${DMG_STAGE}"' EXIT
cp -R "${APP_BUNDLE}" "${DMG_STAGE}/SSHTun.app"
ln -s /Applications "${DMG_STAGE}/Applications"

if command -v create-dmg >/dev/null 2>&1; then
    create-dmg \
        --volname "SSHTun ${VERSION}" \
        --volicon "${APP_BUNDLE}/Contents/Resources/AppIcon.icns" \
        --window-size 600 380 \
        --icon-size 100 \
        --icon "SSHTun.app" 160 185 \
        --app-drop-link 440 185 \
        "${DMG_PATH}" \
        "${APP_BUNDLE}"
else
    hdiutil create \
        -volname "SSHTun ${VERSION}" \
        -srcfolder "${DMG_STAGE}" \
        -ov -format UDZO \
        "${DMG_PATH}" >/dev/null
fi

chmod +x "${REPO_ROOT}/packaging/macos/pkg-scripts/postinstall"
PKG_ARGS=(
    --component "${APP_BUNDLE}"
    --install-location /Applications
    --scripts "${REPO_ROOT}/packaging/macos/pkg-scripts"
    --identifier io.github.sshtun.SSHTun
    --version "${VERSION}"
)
if [[ -n "${MACOS_INSTALLER_IDENTITY:-}" ]]; then
    PKG_ARGS+=(--sign "${MACOS_INSTALLER_IDENTITY}")
fi
pkgbuild "${PKG_ARGS[@]}" "${PKG_PATH}" >/dev/null

echo ""
echo "Build complete!"
ls -lh "${UNIVERSAL_CLI}" "${DMG_PATH}" "${PKG_PATH}"
du -sh "${APP_BUNDLE}"
