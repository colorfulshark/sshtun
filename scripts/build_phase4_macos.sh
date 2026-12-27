#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-${SSHTUN_VERSION:-0.1.0}}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${SSHTUN_DIST_DIR:-${REPO_ROOT}/dist}"
APP_BUNDLE="${DIST_DIR}/SSHTun.app"
DMG_PATH="${DIST_DIR}/sshtun-${VERSION}-macos-universal2.dmg"
PKG_PATH="${DIST_DIR}/sshtun-${VERSION}-macos-universal2.pkg"
CLI_TARBALL="${DIST_DIR}/sshtun-${VERSION}-universal-apple-darwin.tar.gz"
SIGN_IDENTITY="${MACOS_SIGN_IDENTITY:--}"
INSTALLER_IDENTITY="${MACOS_INSTALLER_IDENTITY:-}"
REQUIRE_SIGNING="${REQUIRE_SIGNING:-0}"
SKIP_NOTARIZE="${SKIP_NOTARIZE:-0}"

cd "${REPO_ROOT}"
mkdir -p "${DIST_DIR}"

if [[ "${REQUIRE_SIGNING}" == "1" ]]; then
    if [[ "${SIGN_IDENTITY}" == "-" || -z "${SIGN_IDENTITY}" ]]; then
        echo "error: REQUIRE_SIGNING=1 requires MACOS_SIGN_IDENTITY (Developer ID Application)" >&2
        exit 1
    fi
    if [[ -z "${INSTALLER_IDENTITY}" ]]; then
        echo "error: REQUIRE_SIGNING=1 requires MACOS_INSTALLER_IDENTITY (Developer ID Installer)" >&2
        exit 1
    fi
fi

echo "==> [1/7] Ensuring Rust Darwin targets (aarch64-apple-darwin + x86_64-apple-darwin)..."
rustup target add aarch64-apple-darwin x86_64-apple-darwin >/dev/null

echo "==> [2/7] Building Rust sshtun Universal2 (arm64 + x86_64) release binary..."
cargo build --release --locked --package sshtun-cli --target aarch64-apple-darwin
cargo build --release --locked --package sshtun-cli --target x86_64-apple-darwin

UNIVERSAL_CLI="${DIST_DIR}/sshtun-universal2"
lipo -create \
    "${REPO_ROOT}/target/aarch64-apple-darwin/release/sshtun" \
    "${REPO_ROOT}/target/x86_64-apple-darwin/release/sshtun" \
    -output "${UNIVERSAL_CLI}"
chmod +x "${UNIVERSAL_CLI}"
lipo -info "${UNIVERSAL_CLI}"

echo "==> [3/7] Exporting IPC JSON Schema (single source of truth)..."
mkdir -p "${REPO_ROOT}/apps/macos/Schema"
"${UNIVERSAL_CLI}" schema --out "${REPO_ROOT}/apps/macos/Schema/ipc-schema.json"

echo "==> [4/7] Building SwiftUI + AppKit SSHTunApp Universal2 (arm64 + x86_64)..."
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

echo "==> [5/7] Assembling ${APP_BUNDLE} and signing (identity=${SIGN_IDENTITY})..."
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

# Export standalone Universal2 CLI tarball (using signed binary)
CLI_STAGE="$(mktemp -d /tmp/sshtun-cli-stage.XXXXXX)"
DMG_STAGE="$(mktemp -d /tmp/sshtun-dmg-stage.XXXXXX)"
trap 'rm -rf "${CLI_STAGE}" "${DMG_STAGE}"' EXIT
cp "${APP_BUNDLE}/Contents/MacOS/sshtun" "${CLI_STAGE}/sshtun"
tar -C "${CLI_STAGE}" -czf "${CLI_TARBALL}" sshtun

echo "==> [6/7] Packaging Universal2 .dmg and .pkg installers..."
rm -f "${DMG_PATH}" "${PKG_PATH}"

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

if [[ "${SIGN_IDENTITY}" != "-" ]]; then
    codesign --force --timestamp --sign "${SIGN_IDENTITY}" "${DMG_PATH}"
    codesign --verify --verbose=2 "${DMG_PATH}"
fi

chmod +x "${REPO_ROOT}/packaging/macos/pkg-scripts/postinstall"
PKG_ROOT="${DMG_STAGE}/pkg-root"
PKG_COMP_PLIST="${DMG_STAGE}/components.plist"
mkdir -p "${PKG_ROOT}"
cp -R "${APP_BUNDLE}" "${PKG_ROOT}/SSHTun.app"
pkgbuild --analyze --root "${PKG_ROOT}" "${PKG_COMP_PLIST}" >/dev/null
/usr/libexec/PlistBuddy -c "Set :0:BundleIsRelocatable false" "${PKG_COMP_PLIST}"

PKG_ARGS=(
    --root "${PKG_ROOT}"
    --component-plist "${PKG_COMP_PLIST}"
    --install-location /Applications
    --scripts "${REPO_ROOT}/packaging/macos/pkg-scripts"
    --identifier io.github.sshtun.SSHTun
    --version "${VERSION}"
)
if [[ -n "${INSTALLER_IDENTITY}" ]]; then
    PKG_ARGS+=(--sign "${INSTALLER_IDENTITY}" --timestamp)
fi
pkgbuild "${PKG_ARGS[@]}" "${PKG_PATH}" >/dev/null

echo "==> [7/7] Apple Notarization & Stapling check..."
notarize_and_staple() {
    local artifact="$1"
    if [[ -n "${APPLE_API_KEY_PATH:-}" && -n "${APPLE_API_KEY_ID:-}" && -n "${APPLE_API_ISSUER_ID:-}" ]]; then
        echo "  Submitting ${artifact} to Apple notarytool (App Store Connect API Key)..."
        xcrun notarytool submit "${artifact}" \
            --key "${APPLE_API_KEY_PATH}" \
            --key-id "${APPLE_API_KEY_ID}" \
            --issuer "${APPLE_API_ISSUER_ID}" \
            --wait
    elif [[ -n "${APPLE_ID:-}" && -n "${APPLE_APP_SPECIFIC_PASSWORD:-}" && -n "${APPLE_TEAM_ID:-}" ]]; then
        echo "  Submitting ${artifact} to Apple notarytool (Apple ID)..."
        xcrun notarytool submit "${artifact}" \
            --apple-id "${APPLE_ID}" \
            --password "${APPLE_APP_SPECIFIC_PASSWORD}" \
            --team-id "${APPLE_TEAM_ID}" \
            --wait
    else
        return 1
    fi
    xcrun stapler staple "${artifact}"
    xcrun stapler validate "${artifact}"
    return 0
}

if [[ "${SKIP_NOTARIZE}" != "1" && "${SIGN_IDENTITY}" != "-" ]]; then
    if notarize_and_staple "${DMG_PATH}"; then
        echo "  [OK] DMG notarized & stapled"
        notarize_and_staple "${PKG_PATH}"
        echo "  [OK] PKG notarized & stapled"
        spctl --assess --type execute --verbose=4 "${APP_BUNDLE}" || true
    elif [[ "${REQUIRE_SIGNING}" == "1" ]]; then
        echo "error: REQUIRE_SIGNING=1 but Apple notarization credentials are not configured" >&2
        exit 1
    else
        echo "  [INFO] Developer ID signed; skipping notarization (no APPLE_API_KEY_* or APPLE_ID credentials set)"
    fi
else
    echo "  [INFO] Ad-hoc signed build; skipping Apple notarization"
fi

echo ""
echo "Build complete!"
ls -lh "${UNIVERSAL_CLI}" "${CLI_TARBALL}" "${DMG_PATH}" "${PKG_PATH}"
du -sh "${APP_BUNDLE}"
