#!/usr/bin/env bash
set -euo pipefail

# Phase 5 Linux Lifecycle Regression Suite:
# Verifies Clean Bare-Metal Install (V1) -> Upgrade Overwrite (V1 -> V2) -> Complete Uninstall
# across:
#   1. Linux Server (.deb on Debian 13 systemd container + .rpm on Rocky Linux 9 systemd container)
#      + arm64/aarch64 static ELF & package metadata/scriptlet verification
#   2. Linux Desktop (sshtun-desktop .deb + .rpm, X11 + Wayland smoke test, upgrade & clean removal)
#
# Modes:
#   --all            (default) Run server + desktop Docker container regressions
#   --server-only    Run Linux Server (.deb + .rpm + arm64 inspection) only
#   --desktop-docker Run Linux Desktop Docker container regression only
#   --desktop-native Run Linux Desktop regression directly on native CI runner (ubuntu-24.04 / ubuntu-24.04-arm)

MODE="${1:---all}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${SSHTUN_VERSION:-0.1.0}"
UPGRADE_VERSION="${SSHTUN_UPGRADE_VERSION:-0.1.1}"
DIST_DIR="${SSHTUN_DIST_DIR:-${ROOT_DIR}/dist}"

HOST_ARCH="${SSHTUN_ARCH:-$(uname -m)}"
case "${HOST_ARCH}" in
    x86_64|amd64)
        DEB_ARCH="amd64"
        RPM_ARCH="x86_64"
        ;;
    aarch64|arm64)
        DEB_ARCH="arm64"
        RPM_ARCH="aarch64"
        ;;
    *)
        echo "error: unsupported arch '${HOST_ARCH}'" >&2
        exit 1
        ;;
esac

WORK_TMP="$(mktemp -d)"
CONTAINERS=()
cleanup() {
    for c in "${CONTAINERS[@]:-}"; do
        docker rm -f "$c" >/dev/null 2>&1 || true
    done
    rm -rf "${WORK_TMP}"
}
trap cleanup EXIT

wait_systemd() {
    local cname="$1"
    for _ in $(seq 1 40); do
        local st
        st="$(docker exec "$cname" systemctl is-system-running 2>/dev/null || true)"
        if [[ "$st" == "running" || "$st" == "degraded" ]]; then
            return 0
        fi
        sleep 0.5
    done
    echo "error: systemd did not boot in container $cname" >&2
    return 1
}

build_upgrade_server_packages() {
    local out_dir="$1"
    mkdir -p "${out_dir}"
    local bin_x64="${ROOT_DIR}/target/x86_64-unknown-linux-musl/release/sshtun"
    local bin_arm64="${ROOT_DIR}/target/aarch64-unknown-linux-musl/release/sshtun"
    if [[ ! -x "${bin_x64}" || ! -x "${bin_arm64}" ]]; then
        echo "error: compiled musl binaries missing under target/*-musl/release/sshtun" >&2
        exit 1
    fi
    for pair in "amd64:${bin_x64}:x86_64" "arm64:${bin_arm64}:aarch64"; do
        IFS=: read -r darch bin rarch <<< "${pair}"
        sed \
            -e "s|\${SSHTUN_VERSION}|${UPGRADE_VERSION}|g" \
            -e "s|\${SSHTUN_ARCH}|${darch}|g" \
            -e "s|\${SSHTUN_BIN}|${bin}|g" \
            "${ROOT_DIR}/packaging/nfpm/sshtun.yaml" > "${out_dir}/${darch}.yaml"
        (
            cd "${ROOT_DIR}"
            nfpm package --config "${out_dir}/${darch}.yaml" --packager deb --target "${out_dir}/sshtun_${UPGRADE_VERSION}_${darch}.deb"
            nfpm package --config "${out_dir}/${darch}.yaml" --packager rpm --target "${out_dir}/sshtun-${UPGRADE_VERSION}-1.${rarch}.rpm"
        )
    done
}

build_upgrade_desktop_packages() {
    local out_dir="$1"
    mkdir -p "${out_dir}"
    local bin_desktop="${ROOT_DIR}/target/release/sshtun-desktop"
    if [[ ! -x "${bin_desktop}" ]]; then
        echo "error: compiled desktop binary missing at ${bin_desktop}" >&2
        exit 1
    fi
    sed \
        -e "s|\${SSHTUN_VERSION}|${UPGRADE_VERSION}|g" \
        -e "s|\${SSHTUN_ARCH}|${DEB_ARCH}|g" \
        -e "s|\${SSHTUN_DESKTOP_BIN}|${bin_desktop}|g" \
        "${ROOT_DIR}/packaging/nfpm/sshtun-desktop.yaml" > "${out_dir}/desktop-${DEB_ARCH}.yaml"
    (
        cd "${ROOT_DIR}"
        nfpm package --config "${out_dir}/desktop-${DEB_ARCH}.yaml" --packager deb --target "${out_dir}/sshtun-desktop_${UPGRADE_VERSION}_${DEB_ARCH}.deb"
        nfpm package --config "${out_dir}/desktop-${DEB_ARCH}.yaml" --packager rpm --target "${out_dir}/sshtun-desktop-${UPGRADE_VERSION}-1.${RPM_ARCH}.rpm"
    )
}

verify_server_container_lifecycle() {
    local label="$1"
    local image="$2"
    local cname="$3"
    local pkg_v1="$4"
    local pkg_v2="$5"
    local pkg_type="$6"

    echo ""
    echo "=========================================================================="
    echo "==> [Server Lifecycle] ${label} (${pkg_type}): Clean ${VERSION} -> Upgrade ${UPGRADE_VERSION} -> Uninstall"
    echo "=========================================================================="

    docker run -d \
        --name "$cname" \
        --privileged \
        --cgroupns=host \
        --tmpfs /tmp --tmpfs /run --tmpfs /run/lock \
        -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
        -v "${DIST_DIR}:/dist-v1:ro" \
        -v "${WORK_TMP}/v2-server:/dist-v2:ro" \
        "$image" >/dev/null
    CONTAINERS+=("$cname")

    wait_systemd "$cname"
    echo "  [1/4] Clean bare-metal install (${VERSION})..."
    if [[ "$pkg_type" == "deb" ]]; then
        docker exec "$cname" dpkg -i "/dist-v1/$(basename "${pkg_v1}")"
        docker exec "$cname" dpkg-query -W -f='${Version}\n' sshtun | grep -qx "${VERSION}"
    else
        docker exec "$cname" rpm -ivh "/dist-v1/$(basename "${pkg_v1}")"
        docker exec "$cname" rpm -q --qf '%{VERSION}\n' sshtun | grep -qx "${VERSION}"
    fi
    docker exec "$cname" id sshtun >/dev/null
    docker exec "$cname" sh -c '! ldd /usr/bin/sshtun 2>&1 | grep -q "libc.so"'
    docker exec "$cname" systemctl enable --now sshtun
    docker exec "$cname" systemctl is-active --quiet sshtun
    docker exec "$cname" sshtun --json ping | grep -q '"ok": true'

    # Seed custom user config in /etc/sshtun/config.toml & /etc/sshtun/conf.d/
    docker exec "$cname" sh -c 'cat <<EOF > /etc/sshtun/config.toml
version = 1
[[hosts]]
id = "persist-host"
hostname = "203.0.113.55"
port = 22
username = "ops"
[hosts.auth]
type = "agent"
EOF
cat <<EOF > /etc/sshtun/conf.d/20-lifecycle.toml
[[tunnels]]
id = "persist-lr"
name = "persist-lr"
host_id = "persist-host"
mode = "l-r"
local_bind = "127.0.0.1"
local_port = 16543
remote_host = "10.0.2.10"
remote_port = 5432
auto_start = false
EOF'
    docker exec "$cname" sshtun --json config reload | grep -q '"hosts_count": 1'
    local pid_v1
    pid_v1="$(docker exec "$cname" systemctl show -p MainPID --value sshtun)"
    echo "  [OK] V1 active (MainPID=${pid_v1}), custom config & conf.d loaded"

    echo "  [2/4] Upgrade overwrite (${VERSION} -> ${UPGRADE_VERSION}) while daemon is running..."
    if [[ "$pkg_type" == "deb" ]]; then
        docker exec "$cname" dpkg -i --force-confold "/dist-v2/$(basename "${pkg_v2}")"
        docker exec "$cname" dpkg-query -W -f='${Version}\n' sshtun | grep -qx "${UPGRADE_VERSION}"
    else
        docker exec "$cname" rpm -Uvh "/dist-v2/$(basename "${pkg_v2}")"
        docker exec "$cname" rpm -q --qf '%{VERSION}\n' sshtun | grep -qx "${UPGRADE_VERSION}"
    fi

    sleep 0.5
    docker exec "$cname" systemctl is-active --quiet sshtun
    local pid_v2
    pid_v2="$(docker exec "$cname" systemctl show -p MainPID --value sshtun)"
    test "${pid_v1}" != "${pid_v2}"
    docker exec "$cname" sshtun --json ping | grep -q '"ok": true'
    docker exec "$cname" sshtun --json host list | grep -q "persist-host"
    docker exec "$cname" sshtun --json status | grep -q "persist-lr"
    echo "  [OK] Upgraded to ${UPGRADE_VERSION}, daemon smoothly restarted (MainPID ${pid_v1} -> ${pid_v2}), user config preserved"

    echo "  [3/4] Complete uninstall & leftover verification..."
    if [[ "$pkg_type" == "deb" ]]; then
        docker exec "$cname" dpkg -r sshtun
        docker exec "$cname" sh -c '! systemctl is-active --quiet sshtun'
        docker exec "$cname" sh -c '! test -e /usr/bin/sshtun'
        # Config preserved after regular remove, removed on purge
        docker exec "$cname" test -f /etc/sshtun/config.toml
        docker exec "$cname" dpkg -P sshtun
        docker exec "$cname" sh -c '! test -d /var/lib/sshtun'
        docker exec "$cname" sh -c '! dpkg -s sshtun >/dev/null 2>&1'
    else
        docker exec "$cname" rpm -e sshtun
        docker exec "$cname" sh -c '! systemctl is-active --quiet sshtun'
        docker exec "$cname" sh -c '! test -e /usr/bin/sshtun'
        docker exec "$cname" sh -c '! test -e /usr/lib/systemd/system/sshtun.service'
        docker exec "$cname" sh -c '! rpm -q sshtun >/dev/null 2>&1'
    fi
    echo "  [OK] Clean uninstall verified (${label})"
}

verify_server_arm64_artifacts() {
    echo ""
    echo "==> [Server arm64] Inspecting aarch64 static musl ELF, .deb, .rpm & .tar.gz artifacts..."
    local deb_arm="${DIST_DIR}/sshtun_${VERSION}_arm64.deb"
    local rpm_arm="${DIST_DIR}/sshtun-${VERSION}-1.aarch64.rpm"
    local tgz_arm="${DIST_DIR}/sshtun-${VERSION}-aarch64-unknown-linux-musl.tar.gz"
    local deb_arm_v2="${WORK_TMP}/v2-server/sshtun_${UPGRADE_VERSION}_arm64.deb"
    local rpm_arm_v2="${WORK_TMP}/v2-server/sshtun-${UPGRADE_VERSION}-1.aarch64.rpm"

    for f in "${deb_arm}" "${rpm_arm}" "${tgz_arm}" "${deb_arm_v2}" "${rpm_arm_v2}"; do
        test -f "${f}"
    done

    dpkg-deb -I "${deb_arm}" | grep -q "Architecture: arm64"
    dpkg-deb -I "${deb_arm}" | grep -q "Version: ${VERSION}"
    dpkg-deb -I "${deb_arm_v2}" | grep -q "Version: ${UPGRADE_VERSION}"
    rpm --dbpath "${WORK_TMP}/rpmdb" -qip "${rpm_arm}" | grep -q "Architecture.*aarch64"
    rpm --dbpath "${WORK_TMP}/rpmdb" -qip "${rpm_arm_v2}" | grep -q "Version.*${UPGRADE_VERSION}"

    local extract_dir="${WORK_TMP}/arm64-extract"
    mkdir -p "${extract_dir}/deb" "${extract_dir}/tgz"
    dpkg-deb -x "${deb_arm}" "${extract_dir}/deb"
    tar -xzf "${tgz_arm}" -C "${extract_dir}/tgz"
    file "${extract_dir}/deb/usr/bin/sshtun" | grep -q "ARM aarch64"
    file "${extract_dir}/deb/usr/bin/sshtun" | grep -q "statically linked"
    cmp -s "${extract_dir}/deb/usr/bin/sshtun" "${extract_dir}/tgz/sshtun"
    echo "  [OK] arm64 .deb, .rpm, .tar.gz & V2 upgrade packages verified (ELF 64-bit ARM aarch64, statically linked)"
}

verify_desktop_docker_lifecycle() {
    echo ""
    echo "=========================================================================="
    echo "==> [Desktop Lifecycle] Docker (${DEB_ARCH}): Clean ${VERSION} -> Upgrade ${UPGRADE_VERSION} -> X11/Wayland -> Uninstall"
    echo "=========================================================================="

    build_upgrade_desktop_packages "${WORK_TMP}/v2-desktop"
    local deb_core_v1="${DIST_DIR}/sshtun_${VERSION}_${DEB_ARCH}.deb"
    local deb_desk_v1="${DIST_DIR}/sshtun-desktop_${VERSION}_${DEB_ARCH}.deb"
    local deb_desk_v2="${WORK_TMP}/v2-desktop/sshtun-desktop_${UPGRADE_VERSION}_${DEB_ARCH}.deb"
    local rpm_desk_v1="${DIST_DIR}/sshtun-desktop-${VERSION}-1.${RPM_ARCH}.rpm"

    test -f "${deb_core_v1}"
    test -f "${deb_desk_v1}"
    test -f "${deb_desk_v2}"
    test -f "${rpm_desk_v1}"
    rpm --dbpath "${WORK_TMP}/rpmdb" -qip "${rpm_desk_v1}" | grep -q "Name.*sshtun-desktop"
    rpm --dbpath "${WORK_TMP}/rpmdb" -qlp "${rpm_desk_v1}" | grep -q "/usr/bin/sshtun-desktop"

    docker run --rm \
        -e SSHTUN_V1="${VERSION}" \
        -e SSHTUN_V2="${UPGRADE_VERSION}" \
        -e SSHTUN_DEB_ARCH="${DEB_ARCH}" \
        -v "${DIST_DIR}:/dist-v1:ro" \
        -v "${WORK_TMP}/v2-desktop:/dist-v2:ro" \
        "sshtun-gtk4-builder:latest" \
        bash -c '
            set -euo pipefail
            echo "  [1/3] Clean install V1 (sshtun + sshtun-desktop)..."
            dpkg -i "/dist-v1/sshtun_${SSHTUN_V1}_${SSHTUN_DEB_ARCH}.deb" "/dist-v1/sshtun-desktop_${SSHTUN_V1}_${SSHTUN_DEB_ARCH}.deb"
            dpkg-query -W -f="\${Version}\n" sshtun-desktop | grep -qx "${SSHTUN_V1}"
            test -x /usr/bin/sshtun-desktop
            test -f /usr/share/applications/io.github.sshtun.SSHTun.desktop
            test -f /usr/share/icons/hicolor/scalable/apps/io.github.sshtun.SSHTun.svg
            test -f /usr/share/metainfo/io.github.sshtun.SSHTun.metainfo.xml
            test -f /usr/lib/systemd/user/sshtun.service

            echo "  [2/3] Upgrade overwrite V1 -> V2 & live X11 + Wayland smoke test..."
            dpkg -i "/dist-v2/sshtun-desktop_${SSHTUN_V2}_${SSHTUN_DEB_ARCH}.deb"
            dpkg-query -W -f="\${Version}\n" sshtun-desktop | grep -qx "${SSHTUN_V2}"

            TMPDIR="$(mktemp -d)"
            SOCK="${TMPDIR}/sshtun.sock"
            /usr/bin/sshtun daemon --socket "${SOCK}" --config "${TMPDIR}/config.toml" --audit-log "${TMPDIR}/audit.jsonl" >/tmp/daemon.log 2>&1 &
            DPID=$!
            trap "kill ${DPID} 2>/dev/null || true" EXIT
            for _ in $(seq 1 40); do [ -S "${SOCK}" ] && break; sleep 0.1; done
            /usr/bin/sshtun --socket "${SOCK}" host add upg-jump --addr 203.0.113.10:22 --user ops --agent
            /usr/bin/sshtun --socket "${SOCK}" tunnel add upg-lr --host upg-jump --mode l-r --local 127.0.0.1:15432 --remote 10.0.1.5:5432

            Xvfb :99 -screen 0 1280x800x24 -nolisten tcp >/tmp/xvfb.log 2>&1 &
            XPID=$!
            sleep 0.4
            dbus-run-session -- env DISPLAY=:99 GDK_BACKEND=x11 GSK_RENDERER=cairo \
                /usr/bin/sshtun-desktop --socket "${SOCK}" --smoke-test
            kill "${XPID}" 2>/dev/null || true

            export XDG_RUNTIME_DIR="${TMPDIR}/xdg"
            mkdir -p "${XDG_RUNTIME_DIR}" && chmod 700 "${XDG_RUNTIME_DIR}"
            weston --backend=headless --socket=wayland-1 --width=1280 --height=800 >/tmp/weston.log 2>&1 &
            WPID=$!
            for _ in $(seq 1 40); do [ -S "${XDG_RUNTIME_DIR}/wayland-1" ] && break; sleep 0.1; done
            dbus-run-session -- env WAYLAND_DISPLAY=wayland-1 GDK_BACKEND=wayland GSK_RENDERER=cairo \
                /usr/bin/sshtun-desktop --socket "${SOCK}" --smoke-test
            kill "${WPID}" 2>/dev/null || true
            /usr/bin/sshtun --socket "${SOCK}" --json ping | grep -q "\"ok\": true"

            echo "  [3/3] Complete uninstall of sshtun-desktop & sshtun..."
            kill "${DPID}" 2>/dev/null || true
            dpkg -P sshtun-desktop sshtun
            ! test -e /usr/bin/sshtun-desktop
            ! test -e /usr/bin/sshtun
            ! test -e /usr/share/applications/io.github.sshtun.SSHTun.desktop
            ! test -e /usr/share/icons/hicolor/scalable/apps/io.github.sshtun.SSHTun.svg
            ! test -e /usr/lib/systemd/user/sshtun.service
            echo "  [OK] Linux Desktop clean install -> upgrade -> X11/Wayland smoke -> complete uninstall PASSED"
        '
}

verify_desktop_native_lifecycle() {
    echo ""
    echo "==> [Desktop Native CI Lifecycle] (${DEB_ARCH}): Install ${VERSION} -> Upgrade ${UPGRADE_VERSION} -> X11 Smoke -> Uninstall"
    build_upgrade_desktop_packages "${WORK_TMP}/v2-desktop"

    # Build a temporary native sshtun core .deb so `sshtun-desktop` Depends: sshtun is satisfied on native runner
    (
        cd "${ROOT_DIR}"
        cargo build --release --locked -p sshtun-cli
    )
    local native_cli="${ROOT_DIR}/target/release/sshtun"
    sed \
        -e "s|\${SSHTUN_VERSION}|${VERSION}|g" \
        -e "s|\${SSHTUN_ARCH}|${DEB_ARCH}|g" \
        -e "s|\${SSHTUN_BIN}|${native_cli}|g" \
        "${ROOT_DIR}/packaging/nfpm/sshtun.yaml" > "${WORK_TMP}/native-core.yaml"
    (
        cd "${ROOT_DIR}"
        nfpm package --config "${WORK_TMP}/native-core.yaml" --packager deb --target "${WORK_TMP}/sshtun_${VERSION}_${DEB_ARCH}.deb"
    )

    sudo dpkg -i "${WORK_TMP}/sshtun_${VERSION}_${DEB_ARCH}.deb" "${DIST_DIR}/sshtun-desktop_${VERSION}_${DEB_ARCH}.deb"
    dpkg-query -W -f='${Version}\n' sshtun-desktop | grep -qx "${VERSION}"

    sudo dpkg -i "${WORK_TMP}/v2-desktop/sshtun-desktop_${UPGRADE_VERSION}_${DEB_ARCH}.deb"
    dpkg-query -W -f='${Version}\n' sshtun-desktop | grep -qx "${UPGRADE_VERSION}"

    local sock="${WORK_TMP}/sshtun.sock"
    /usr/bin/sshtun daemon --socket "${sock}" --config "${WORK_TMP}/config.toml" --audit-log "${WORK_TMP}/audit.jsonl" >/tmp/daemon-native.log 2>&1 &
    local dpid=$!
    for _ in $(seq 1 40); do [ -S "${sock}" ] && break; sleep 0.1; done
    /usr/bin/sshtun --socket "${sock}" host add ci-jump --addr 203.0.113.10:22 --user ops --agent
    /usr/bin/sshtun --socket "${sock}" tunnel add ci-lr --host ci-jump --mode l-r --local 127.0.0.1:15432 --remote 10.0.1.5:5432
    Xvfb :99 -screen 0 1280x800x24 -nolisten tcp >/tmp/xvfb-native.log 2>&1 &
    local xpid=$!
    sleep 0.5
    dbus-run-session -- env DISPLAY=:99 GDK_BACKEND=x11 GSK_RENDERER=cairo \
        /usr/bin/sshtun-desktop --socket "${sock}" --smoke-test
    kill "${xpid}" "${dpid}" 2>/dev/null || true

    sudo dpkg -P sshtun-desktop sshtun
    ! test -e /usr/bin/sshtun-desktop
    ! test -e /usr/share/applications/io.github.sshtun.SSHTun.desktop
    echo "  [OK] Native Linux Desktop (${DEB_ARCH}) lifecycle regression PASSED"
}

case "${MODE}" in
    --server-only)
        build_upgrade_server_packages "${WORK_TMP}/v2-server"
        docker build -f "${ROOT_DIR}/tests/docker/Dockerfile.systemd-debian" -t sshtun-systemd-debian:latest "${ROOT_DIR}/tests/docker" >/dev/null
        docker build -f "${ROOT_DIR}/tests/docker/Dockerfile.systemd-rocky" -t sshtun-systemd-rocky:latest "${ROOT_DIR}/tests/docker" >/dev/null
        verify_server_container_lifecycle "Debian 13 (x86_64)" "sshtun-systemd-debian:latest" "sshtun-p5-deb" \
            "${DIST_DIR}/sshtun_${VERSION}_amd64.deb" "${WORK_TMP}/v2-server/sshtun_${UPGRADE_VERSION}_amd64.deb" "deb"
        verify_server_container_lifecycle "Rocky Linux 9 (x86_64)" "sshtun-systemd-rocky:latest" "sshtun-p5-rpm" \
            "${DIST_DIR}/sshtun-${VERSION}-1.x86_64.rpm" "${WORK_TMP}/v2-server/sshtun-${UPGRADE_VERSION}-1.x86_64.rpm" "rpm"
        verify_server_arm64_artifacts
        ;;
    --desktop-docker)
        verify_desktop_docker_lifecycle
        ;;
    --desktop-native)
        verify_desktop_native_lifecycle
        ;;
    --all)
        build_upgrade_server_packages "${WORK_TMP}/v2-server"
        docker build -f "${ROOT_DIR}/tests/docker/Dockerfile.systemd-debian" -t sshtun-systemd-debian:latest "${ROOT_DIR}/tests/docker" >/dev/null
        docker build -f "${ROOT_DIR}/tests/docker/Dockerfile.systemd-rocky" -t sshtun-systemd-rocky:latest "${ROOT_DIR}/tests/docker" >/dev/null
        verify_server_container_lifecycle "Debian 13 (x86_64)" "sshtun-systemd-debian:latest" "sshtun-p5-deb" \
            "${DIST_DIR}/sshtun_${VERSION}_amd64.deb" "${WORK_TMP}/v2-server/sshtun_${UPGRADE_VERSION}_amd64.deb" "deb"
        verify_server_container_lifecycle "Rocky Linux 9 (x86_64)" "sshtun-systemd-rocky:latest" "sshtun-p5-rpm" \
            "${DIST_DIR}/sshtun-${VERSION}-1.x86_64.rpm" "${WORK_TMP}/v2-server/sshtun-${UPGRADE_VERSION}-1.x86_64.rpm" "rpm"
        verify_server_arm64_artifacts
        verify_desktop_docker_lifecycle
        ;;
    *)
        echo "usage: $0 [--all|--server-only|--desktop-docker|--desktop-native]" >&2
        exit 2
        ;;
esac

echo ""
echo "==> ALL Phase 5 Linux lifecycle regressions PASSED (${MODE})!"
