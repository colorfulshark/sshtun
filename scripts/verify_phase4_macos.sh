#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.1.0}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"
APP_BUNDLE="${DIST_DIR}/SSHTun.app"
APP_EXEC="${APP_BUNDLE}/Contents/MacOS/SSHTunApp"
DAEMON_EXEC="${APP_BUNDLE}/Contents/MacOS/sshtun"
DMG_PATH="${DIST_DIR}/sshtun-${VERSION}-macos-universal2.dmg"
PKG_PATH="${DIST_DIR}/sshtun-${VERSION}-macos-universal2.pkg"

cd "${REPO_ROOT}"

echo "==> [1/6] Running Rust clippy & workspace tests (macOS Keychain, UDS 0600 + LOCAL_PEERCRED, Daemon, CLI, TUI)..."
cargo clippy --workspace --exclude sshtun-gui-linux --all-targets -- -D warnings
cargo test --workspace --exclude sshtun-gui-linux

echo "==> [2/6] Running Swift SSHTunCoreTests (XCTest + live UDS daemon E2E)..."
swift test --package-path "${REPO_ROOT}/apps/macos"

echo "==> [3/6] Verifying Universal2 (arm64 + x86_64) Mach-O slices & bundle integrity..."
for bin in "${APP_EXEC}" "${DAEMON_EXEC}"; do
    if [[ ! -x "${bin}" ]]; then
        echo "error: missing executable ${bin} (run scripts/build_phase4_macos.sh first)" >&2
        exit 1
    fi
    info="$(lipo -info "${bin}")"
    echo "  ${info}"
    if [[ "${info}" != *"arm64"* || "${info}" != *"x86_64"* ]]; then
        echo "error: ${bin} is not a Universal2 (arm64 + x86_64) binary!" >&2
        exit 1
    fi
done
plutil -lint "${APP_BUNDLE}/Contents/Info.plist"
codesign --verify --deep --strict "${APP_BUNDLE}"
echo "  codesign & Info.plist verified OK"

echo "==> [4/6] Running live Universal2 SSHTun.app --smoke-test against bundled UDS daemon..."
TMP_DIR="$(mktemp -d /tmp/sshtun-mac-smoke.XXXXXX)"
SOCK_PATH="${TMP_DIR}/s.sock"
CFG_PATH="${TMP_DIR}/config.toml"
AUDIT_PATH="${TMP_DIR}/audit.jsonl"
REPORT_PATH="${TMP_DIR}/smoke-report.json"
DAEMON_PID=""

cleanup() {
    if [[ -n "${DAEMON_PID}" ]] && kill -0 "${DAEMON_PID}" 2>/dev/null; then
        kill "${DAEMON_PID}" 2>/dev/null || true
        wait "${DAEMON_PID}" 2>/dev/null || true
    fi
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

"${DAEMON_EXEC}" daemon --socket "${SOCK_PATH}" --config "${CFG_PATH}" --audit-log "${AUDIT_PATH}" >/dev/null 2>&1 &
DAEMON_PID=$!

for _ in $(seq 1 40); do
    if "${DAEMON_EXEC}" --socket "${SOCK_PATH}" ping >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done

# Seed host + all 4 tunnel modes
"${DAEMON_EXEC}" --socket "${SOCK_PATH}" --non-interactive host add smoke-jump --addr 127.0.0.1:2222 --user ops --agent >/dev/null
"${DAEMON_EXEC}" --socket "${SOCK_PATH}" --non-interactive tunnel add t-lr --host smoke-jump --mode l-r --local 127.0.0.1:15432 --remote 10.0.1.5:5432 >/dev/null
"${DAEMON_EXEC}" --socket "${SOCK_PATH}" --non-interactive tunnel add t-rl --host smoke-jump --mode r-l --remote 127.0.0.1:18080 --local 127.0.0.1:8080 >/dev/null
"${DAEMON_EXEC}" --socket "${SOCK_PATH}" --non-interactive tunnel add t-d --host smoke-jump --mode d --local 127.0.0.1:1080 >/dev/null
"${DAEMON_EXEC}" --socket "${SOCK_PATH}" --non-interactive tunnel add t-r --host smoke-jump --mode r-socks --remote 127.0.0.1:10808 --allow-cidr 192.168.50.0/24 >/dev/null

"${APP_EXEC}" --smoke-test --no-spawn-daemon --socket "${SOCK_PATH}" --report "${REPORT_PATH}"

if [[ ! -f "${REPORT_PATH}" ]]; then
    echo "error: smoke test report was not written to ${REPORT_PATH}" >&2
    exit 1
fi
echo "Smoke Test Report:"
cat "${REPORT_PATH}"
echo ""

python3 - "${REPORT_PATH}" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    r = json.load(f)
assert r["connected"] is True, f"not connected: {r}"
assert r["socket_permissions_octal"] == "0600", f"expected 0600, got {r['socket_permissions_octal']}"
assert r["menu_bar_registered"] is True, f"menu bar not registered: {r}"
assert r["tunnels_count"] == 4, f"expected 4 tunnels: {r}"
assert r["hide_to_menubar_ok"] is True, f"hide to menubar failed: {r}"
assert r["restore_from_menubar_ok"] is True, f"restore from menubar failed: {r}"
assert r["appearance_switch_ok"] is True, f"appearance switch failed: {r}"
assert r["keychain_roundtrip_ok"] is True, f"keychain roundtrip failed: {r}"
assert r["launch_at_login_backend"] == "SMAppService", f"expected SMAppService backend: {r}"
assert r["wakeup_reconnect_triggered"] is True, f"wakeup reconnect not triggered: {r}"
assert r["wakeup_reason"] == "macos_workspace_did_wake", f"unexpected wakeup reason: {r}"
assert r["notification_dispatched"] is True, f"notification not dispatched: {r}"
print("Smoke test assertions: ALL PASSED")
PY

echo "==> [5/6] Verifying daemon keep-alive after UI exit & wake audit log..."
"${DAEMON_EXEC}" --socket "${SOCK_PATH}" ping
LOGS_OUT="$("${DAEMON_EXEC}" --socket "${SOCK_PATH}" logs -n 30)"
if [[ "${LOGS_OUT}" != *"macos_workspace_did_wake"* ]]; then
    echo "error: daemon logs did not record macos_workspace_did_wake reconnect" >&2
    echo "${LOGS_OUT}" >&2
    exit 1
fi
echo "  Daemon keep-alive & wakeup log verified OK"

echo "==> [6/6] Verifying .dmg and .pkg Universal2 installer artifacts..."
hdiutil verify "${DMG_PATH}" >/dev/null
MOUNT_POINT="$(mktemp -d /tmp/sshtun-dmg-mnt.XXXXXX)"
hdiutil attach "${DMG_PATH}" -mountpoint "${MOUNT_POINT}" -nobrowse -readonly >/dev/null
if [[ ! -d "${MOUNT_POINT}/SSHTun.app" || ! -L "${MOUNT_POINT}/Applications" ]]; then
    hdiutil detach "${MOUNT_POINT}" -quiet || true
    rmdir "${MOUNT_POINT}" || true
    echo "error: DMG missing SSHTun.app or Applications symlink" >&2
    exit 1
fi
hdiutil detach "${MOUNT_POINT}" -quiet
rmdir "${MOUNT_POINT}"
echo "  DMG verified OK: ${DMG_PATH}"

PKG_FILES="$(pkgutil --payload-files "${PKG_PATH}")"
if [[ "${PKG_FILES}" != *"SSHTun.app/Contents/MacOS/SSHTunApp"* || "${PKG_FILES}" != *"SSHTun.app/Contents/MacOS/sshtun"* ]]; then
    echo "error: PKG payload missing expected Universal2 binaries" >&2
    echo "${PKG_FILES}" >&2
    exit 1
fi
echo "  PKG verified OK: ${PKG_PATH}"

echo ""
echo "ALL PHASE 4 MACOS VERIFICATIONS PASSED!"
