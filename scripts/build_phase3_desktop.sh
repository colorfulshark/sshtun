#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${SSHTUN_VERSION:-0.1.0}"
DIST_DIR="${ROOT_DIR}/dist"
BUILDER_IMAGE="sshtun-gtk4-builder:latest"

mkdir -p "${DIST_DIR}"

echo "==> Building release sshtun-desktop inside ${BUILDER_IMAGE}..."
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
        cargo build --release -p sshtun-gui-linux
        desktop-file-validate packaging/linux-desktop/io.github.sshtun.SSHTun.desktop
        appstreamcli validate --no-net packaging/linux-desktop/io.github.sshtun.SSHTun.metainfo.xml
    '

BIN_DESKTOP="${ROOT_DIR}/target/release/sshtun-desktop"
file "${BIN_DESKTOP}"

echo "==> Packaging sshtun-desktop (.deb & .rpm) via nFPM..."
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

sed \
    -e "s|\${SSHTUN_VERSION}|${VERSION}|g" \
    -e "s|\${SSHTUN_ARCH}|amd64|g" \
    -e "s|\${SSHTUN_DESKTOP_BIN}|${BIN_DESKTOP}|g" \
    "${ROOT_DIR}/packaging/nfpm/sshtun-desktop.yaml" > "${TMP_DIR}/desktop-amd64.yaml"

(
    cd "${ROOT_DIR}"
    nfpm package --config "${TMP_DIR}/desktop-amd64.yaml" --packager deb --target "${DIST_DIR}/sshtun-desktop_${VERSION}_amd64.deb"
    nfpm package --config "${TMP_DIR}/desktop-amd64.yaml" --packager rpm --target "${DIST_DIR}/sshtun-desktop-${VERSION}-1.x86_64.rpm"
)

ls -lh "${DIST_DIR}"/sshtun-desktop*
