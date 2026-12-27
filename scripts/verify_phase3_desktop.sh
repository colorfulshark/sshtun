#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${SSHTUN_VERSION:-0.1.0}"
BUILDER_IMAGE="sshtun-gtk4-builder:latest"

HOST_ARCH="${SSHTUN_ARCH:-$(uname -m)}"
case "${HOST_ARCH}" in
    x86_64|amd64) DEB_ARCH="amd64" ;;
    aarch64|arm64) DEB_ARCH="arm64" ;;
    *) echo "error: unsupported arch '${HOST_ARCH}'" >&2; exit 1 ;;
esac

DEB_CORE="${ROOT_DIR}/dist/sshtun_${VERSION}_${DEB_ARCH}.deb"
DEB_DESKTOP="${ROOT_DIR}/dist/sshtun-desktop_${VERSION}_${DEB_ARCH}.deb"

if [[ ! -f "${DEB_CORE}" ]]; then
    echo "error: missing ${DEB_CORE} (run scripts/build_phase2_packages.sh first)" >&2
    exit 1
fi
if [[ ! -f "${DEB_DESKTOP}" ]]; then
    echo "error: missing ${DEB_DESKTOP} (run scripts/build_phase3_desktop.sh first)" >&2
    exit 1
fi

echo "==> Running clean container install + Wayland (Weston) + X11 (Xvfb) + D-Bus ksni verification..."
docker run --rm \
    -e SSHTUN_VERSION="${VERSION}" \
    -e SSHTUN_DEB_ARCH="${DEB_ARCH}" \
    -v "${ROOT_DIR}/dist:/dist:ro" \
    -v "${ROOT_DIR}/packaging:/packaging:ro" \
    "${BUILDER_IMAGE}" \
    bash -c '
        set -euo pipefail

        echo "--> 1. Installing sshtun and sshtun-desktop .deb packages..."
        dpkg -i "/dist/sshtun_${SSHTUN_VERSION}_${SSHTUN_DEB_ARCH}.deb" "/dist/sshtun-desktop_${SSHTUN_VERSION}_${SSHTUN_DEB_ARCH}.deb"
        dpkg-deb -I "/dist/sshtun-desktop_${SSHTUN_VERSION}_${SSHTUN_DEB_ARCH}.deb" | grep -E "Package:|Version:|Depends:"
        test -x /usr/bin/sshtun
        test -x /usr/bin/sshtun-desktop
        test -f /usr/share/applications/io.github.sshtun.SSHTun.desktop
        test -f /usr/share/icons/hicolor/scalable/apps/io.github.sshtun.SSHTun.svg
        test -f /usr/share/metainfo/io.github.sshtun.SSHTun.metainfo.xml
        test -f /usr/lib/systemd/user/sshtun.service
        echo "  [OK] Packages & desktop metadata installed cleanly"

        echo "--> 2. Starting background sshtun daemon with all 4 tunnel modes..."
        TMPDIR="$(mktemp -d)"
        SOCK="${TMPDIR}/sshtun.sock"
        CFG="${TMPDIR}/config.toml"
        AUDIT="${TMPDIR}/audit.jsonl"
        /usr/bin/sshtun daemon --socket "${SOCK}" --config "${CFG}" --audit-log "${AUDIT}" >/tmp/daemon.log 2>&1 &
        DAEMON_PID=$!
        trap "kill ${DAEMON_PID} 2>/dev/null || true" EXIT

        for _ in $(seq 1 40); do
            [ -S "${SOCK}" ] && break
            sleep 0.1
        done
        /usr/bin/sshtun --socket "${SOCK}" host add demo-jump --addr 203.0.113.10:22 --user ops --agent
        /usr/bin/sshtun --socket "${SOCK}" tunnel add t-lr --host demo-jump --mode l-r --local 127.0.0.1:15432 --remote 10.0.1.5:5432
        /usr/bin/sshtun --socket "${SOCK}" tunnel add t-rl --host demo-jump --mode r-l --remote 127.0.0.1:18080 --local 127.0.0.1:8080
        /usr/bin/sshtun --socket "${SOCK}" tunnel add t-d --host demo-jump --mode d --local 127.0.0.1:1080
        /usr/bin/sshtun --socket "${SOCK}" tunnel add t-r --host demo-jump --mode r-socks --remote 127.0.0.1:10808 --allow-cidr 192.168.50.0/24
        echo "  [OK] Daemon active with 4 configured tunnel modes"

        echo "--> 3. Verifying X11 backend (Xvfb + GDK_BACKEND=x11 + D-Bus ksni tray)..."
        Xvfb :99 -screen 0 1280x800x24 -nolisten tcp >/tmp/xvfb.log 2>&1 &
        XVFB_PID=$!
        sleep 0.5
        dbus-run-session -- \
            env DISPLAY=:99 GDK_BACKEND=x11 GSK_RENDERER=cairo \
            /usr/bin/sshtun-desktop --socket "${SOCK}" --smoke-test
        kill "${XVFB_PID}" 2>/dev/null || true
        # Verify daemon is STILL alive after GUI exited
        /usr/bin/sshtun --socket "${SOCK}" --json ping | grep -q "\"ok\": true"
        echo "  [OK] X11 verification PASSED (window close-to-tray, tray toggle, dark/light theme, daemon keep-alive)"

        echo "--> 4. Verifying Wayland backend (Weston headless + GDK_BACKEND=wayland + D-Bus ksni tray)..."
        export XDG_RUNTIME_DIR="${TMPDIR}/xdg"
        mkdir -p "${XDG_RUNTIME_DIR}"
        chmod 700 "${XDG_RUNTIME_DIR}"
        weston --backend=headless --socket=wayland-1 --width=1280 --height=800 >/tmp/weston.log 2>&1 &
        WESTON_PID=$!
        for _ in $(seq 1 40); do
            [ -S "${XDG_RUNTIME_DIR}/wayland-1" ] && break
            sleep 0.1
        done
        dbus-run-session -- \
            env WAYLAND_DISPLAY=wayland-1 GDK_BACKEND=wayland GSK_RENDERER=cairo \
            /usr/bin/sshtun-desktop --socket "${SOCK}" --smoke-test
        kill "${WESTON_PID}" 2>/dev/null || true
        # Verify daemon is STILL alive after Wayland GUI exited
        /usr/bin/sshtun --socket "${SOCK}" --json ping | grep -q "\"ok\": true"
        echo "  [OK] Wayland verification PASSED (window close-to-tray, tray toggle, dark/light theme, daemon keep-alive)"

        echo "--> 5. Verifying Flatpak manifest structure..."
        python3 -c "
import pathlib
text = pathlib.Path(\"/packaging/flatpak/io.github.sshtun.SSHTun.yml\").read_text()
for needle in [\"io.github.sshtun.SSHTun\", \"org.gnome.Platform\", \"--socket=wayland\", \"--socket=fallback-x11\", \"org.kde.StatusNotifierWatcher\", \"sshtun-desktop\"]:
    assert needle in text, f\"missing {needle} in Flatpak manifest\"
print(\"  [OK] Flatpak manifest verified\")
"
    '

echo ""
echo "==> ALL Phase 3 Linux Desktop (Wayland + X11 + ksni Tray + Package) verifications PASSED!"
