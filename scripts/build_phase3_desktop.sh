#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${SSHTUN_VERSION:-0.1.0}"
DIST_DIR="${SSHTUN_DIST_DIR:-${ROOT_DIR}/dist}"
USE_DOCKER="${SSHTUN_USE_DOCKER:-1}"
SKIP_BUILD="${SSHTUN_SKIP_BUILD:-0}"
BUILDER_IMAGE="sshtun-gtk4-builder:latest"

HOST_UNAME_ARCH="${SSHTUN_ARCH:-$(uname -m)}"
case "${HOST_UNAME_ARCH}" in
    x86_64|amd64)
        DEB_ARCH="amd64"
        RPM_ARCH="x86_64"
        ;;
    aarch64|arm64)
        DEB_ARCH="arm64"
        RPM_ARCH="aarch64"
        ;;
    *)
        echo "error: unsupported Linux desktop architecture '${HOST_UNAME_ARCH}'" >&2
        exit 1
        ;;
esac

mkdir -p "${DIST_DIR}"
chmod +x "${ROOT_DIR}/packaging/nfpm/scripts/"*.sh

if [[ "${SKIP_BUILD}" != "1" ]]; then
    if [[ "${USE_DOCKER}" == "1" ]]; then
        echo "==> Building release sshtun-desktop (${RPM_ARCH}) inside ${BUILDER_IMAGE}..."
        docker run --rm \
            -u "$(id -u):$(id -g)" \
            -v "${ROOT_DIR}:/work" \
            -v "${RUSTUP_HOME:-$HOME/.rustup}:/rustup:ro" \
            -v "${CARGO_HOME:-$HOME/.cargo}:/cargo" \
            -e HOME=/tmp \
            -e RUSTUP_HOME=/rustup \
            -e CARGO_HOME=/cargo \
            -e PATH="/cargo/bin:/usr/local/bin:/usr/bin:/bin" \
            "${BUILDER_IMAGE}" \
            bash -c '
                set -euo pipefail
                cargo clippy -p sshtun-gui-linux --all-targets -- -D warnings
                cargo test -p sshtun-gui-linux
                cargo build --release --locked -p sshtun-gui-linux
                desktop-file-validate packaging/linux-desktop/io.github.sshtun.SSHTun.desktop
                appstreamcli validate --no-net packaging/linux-desktop/io.github.sshtun.SSHTun.metainfo.xml
            '
    else
        echo "==> Building release sshtun-desktop (${RPM_ARCH}) natively..."
        (
            cd "${ROOT_DIR}"
            cargo clippy -p sshtun-gui-linux --all-targets -- -D warnings
            cargo test -p sshtun-gui-linux
            cargo build --release --locked -p sshtun-gui-linux
            desktop-file-validate packaging/linux-desktop/io.github.sshtun.SSHTun.desktop
            appstreamcli validate --no-net packaging/linux-desktop/io.github.sshtun.SSHTun.metainfo.xml
        )
    fi
fi

BIN_DESKTOP="${ROOT_DIR}/target/release/sshtun-desktop"
file "${BIN_DESKTOP}"

echo "==> Packaging sshtun-desktop (.deb & .rpm, arch=${DEB_ARCH}/${RPM_ARCH}, version=${VERSION}) via nFPM..."
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

sed \
    -e "s|\${SSHTUN_VERSION}|${VERSION}|g" \
    -e "s|\${SSHTUN_ARCH}|${DEB_ARCH}|g" \
    -e "s|\${SSHTUN_DESKTOP_BIN}|${BIN_DESKTOP}|g" \
    "${ROOT_DIR}/packaging/nfpm/sshtun-desktop.yaml" > "${TMP_DIR}/desktop-${DEB_ARCH}.yaml"

(
    cd "${ROOT_DIR}"
    nfpm package --config "${TMP_DIR}/desktop-${DEB_ARCH}.yaml" --packager deb --target "${DIST_DIR}/sshtun-desktop_${VERSION}_${DEB_ARCH}.deb"
    nfpm package --config "${TMP_DIR}/desktop-${DEB_ARCH}.yaml" --packager rpm --target "${DIST_DIR}/sshtun-desktop-${VERSION}-1.${RPM_ARCH}.rpm"
)

ls -lh "${DIST_DIR}/sshtun-desktop_${VERSION}_${DEB_ARCH}.deb" "${DIST_DIR}/sshtun-desktop-${VERSION}-1.${RPM_ARCH}.rpm"
