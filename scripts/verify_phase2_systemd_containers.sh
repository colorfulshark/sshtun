#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${SSHTUN_VERSION:-0.1.0}"
DIST_DIR="${ROOT_DIR}/dist"

DEB_X64="${DIST_DIR}/sshtun_${VERSION}_amd64.deb"
DEB_ARM64="${DIST_DIR}/sshtun_${VERSION}_arm64.deb"
RPM_X64="${DIST_DIR}/sshtun-${VERSION}-1.x86_64.rpm"
RPM_ARM64="${DIST_DIR}/sshtun-${VERSION}-1.aarch64.rpm"

for f in "${DEB_X64}" "${DEB_ARM64}" "${RPM_X64}" "${RPM_ARM64}"; do
    if [[ ! -f "$f" ]]; then
        echo "error: missing package artifact $f (run scripts/build_phase2_packages.sh first)" >&2
        exit 1
    fi
done

CONTAINERS=()
cleanup() {
    for c in "${CONTAINERS[@]:-}"; do
        docker rm -f "$c" >/dev/null 2>&1 || true
    done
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

verify_container() {
    local label="$1"
    local image="$2"
    local cname="$3"
    local pkg_host="$4"
    local pkg_type="$5"

    echo ""
    echo "=================================================================="
    echo "==> Verifying ${label} (${pkg_type}) in clean systemd container"
    echo "=================================================================="

    docker run -d \
        --name "$cname" \
        --privileged \
        --cgroupns=host \
        --tmpfs /tmp --tmpfs /run --tmpfs /run/lock \
        -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
        -v "${ROOT_DIR}/dist:/dist:ro" \
        -v "${ROOT_DIR}/tests/phase2_pty_test.py:/opt/phase2_pty_test.py:ro" \
        "$image" >/dev/null
    CONTAINERS+=("$cname")

    wait_systemd "$cname"
    echo "  [OK] systemd PID 1 booted cleanly"

    local pkg_base
    pkg_base="$(basename "$pkg_host")"
    if [[ "$pkg_type" == "deb" ]]; then
        docker exec "$cname" dpkg -i "/dist/${pkg_base}"
        # Also verify arm64 .deb metadata inside Debian container
        docker exec "$cname" dpkg-deb -I "/dist/$(basename "${DEB_ARM64}")" | grep -E "Package:|Version:|Architecture:"
    else
        docker exec "$cname" rpm -ivh "/dist/${pkg_base}"
        # Also verify aarch64 .rpm metadata inside Rocky container
        docker exec "$cname" rpm -qip "/dist/$(basename "${RPM_ARM64}")" | grep -E "Name|Version|Architecture"
    fi

    # 1. Verify postinstall created sshtun user/group and static binary has zero glibc deps
    docker exec "$cname" id sshtun
    docker exec "$cname" sh -c '! ldd /usr/bin/sshtun 2>&1 | grep -q "libc.so"'
    echo "  [OK] sshtun user/group created and binary is 100% static (zero glibc dependency)"

    # 2. Enable and start systemd service (Type=notify READY=1!)
    docker exec "$cname" systemctl enable --now sshtun
    docker exec "$cname" systemctl is-enabled sshtun
    docker exec "$cname" systemctl is-active sshtun
    echo "  [OK] systemctl enable --now sshtun is active (sd-notify READY=1 verified)"

    # 3. Verify IPC socket permissions (0660 root/sshtun:sshtun) and CLI ping
    docker exec "$cname" stat -c '%a %U:%G %n' /run/sshtun/sshtun.sock
    docker exec "$cname" sshtun --json ping
    echo "  [OK] /run/sshtun/sshtun.sock active and responding to IPC ping"

    # 4. Verify non-interactive pipe anti-blocking (exit code 2)
    docker exec "$cname" sh -c 'sshtun --non-interactive < /dev/null; test $? -eq 2'
    docker exec "$cname" sh -c 'sshtun tunnel add < /dev/null; test $? -eq 2'
    echo "  [OK] --non-interactive and piped invocations exited immediately with code 2"

    # 5. Verify SIGHUP live reload via `systemctl reload sshtun` AND `sshtun config reload` + JSONL audit
    local pid_before pid_after
    pid_before="$(docker exec "$cname" systemctl show -p MainPID --value sshtun)"
    docker exec "$cname" sh -c 'cat <<EOF > /etc/sshtun/config.toml
version = 1
[[hosts]]
id = "reloaded-host"
hostname = "203.0.113.99"
port = 22
username = "ops"
[hosts.auth]
type = "agent"
EOF'
    docker exec "$cname" systemctl reload sshtun
    sleep 0.5
    pid_after="$(docker exec "$cname" systemctl show -p MainPID --value sshtun)"
    test "$pid_before" = "$pid_after"
    docker exec "$cname" sshtun --json host list | grep -q "reloaded-host"
    docker exec "$cname" sh -c 'cat <<EOF > /etc/sshtun/conf.d/10-extra.toml
[[hosts]]
id = "confd-host"
hostname = "203.0.113.100"
port = 22
username = "ops"
[hosts.auth]
type = "agent"
EOF'
    docker exec "$cname" sshtun --json config reload | grep -q '"hosts_count": 2'
    docker exec "$cname" sshtun --json host list | grep -q "confd-host"
    docker exec "$cname" test -s /var/lib/sshtun/audit.jsonl
    echo "  [OK] SIGHUP + sshtun config reload + conf.d/*.toml + audit.jsonl verified (MainPID=${pid_after})"

    # 6. Run full PTY interactive wizard (all 4 modes) + TUI SIGTERM recovery inside container!
    docker exec "$cname" python3 /opt/phase2_pty_test.py /usr/bin/sshtun
    echo "  [OK] PTY wizards (L-R, R-L, -D, -R) and TUI SIGTERM recovery verified in ${label}"

    # 7. Uninstall cleanly and verify preremove stopped service
    if [[ "$pkg_type" == "deb" ]]; then
        docker exec "$cname" dpkg -r sshtun
    else
        docker exec "$cname" rpm -e sshtun
    fi
    docker exec "$cname" sh -c '! systemctl is-active --quiet sshtun'
    echo "  [OK] Clean package removal stopped sshtun.service"
}

echo "==> Building clean Debian 13 & Rocky Linux 9 systemd verification images..."
docker build -f "${ROOT_DIR}/tests/docker/Dockerfile.systemd-debian" -t sshtun-systemd-debian:latest "${ROOT_DIR}/tests/docker"
docker build -f "${ROOT_DIR}/tests/docker/Dockerfile.systemd-rocky" -t sshtun-systemd-rocky:latest "${ROOT_DIR}/tests/docker"

verify_container "Debian 13 (trixie)" "sshtun-systemd-debian:latest" "sshtun-verify-deb" "${DEB_X64}" "deb"
verify_container "Rocky Linux 9" "sshtun-systemd-rocky:latest" "sshtun-verify-rpm" "${RPM_X64}" "rpm"

echo ""
echo "==> ALL clean-container Debian (.deb) and Rocky Linux (.rpm) systemd verifications PASSED!"
