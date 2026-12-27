#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${SSHTUN_VERSION:-0.1.0}"
DIST_DIR="${ROOT_DIR}/dist"
BUILDER_IMAGE="sshtun-musl-builder:latest"

mkdir -p "${DIST_DIR}"

echo "==> Building musl cross-compiler Docker image (${BUILDER_IMAGE})..."
docker build -f "${ROOT_DIR}/packaging/docker/Dockerfile.musl-builder" -t "${BUILDER_IMAGE}" "${ROOT_DIR}/packaging/docker"

RUSTUP_HOME_HOST="${RUSTUP_HOME:-$HOME/.rustup}"
CARGO_HOME_HOST="${CARGO_HOME:-$HOME/.cargo}"

echo "==> Compiling static x86_64-unknown-linux-musl and aarch64-unknown-linux-musl release binaries..."
docker run --rm \
    -u "$(id -u):$(id -g)" \
    -v "${ROOT_DIR}:/work" \
    -v "${RUSTUP_HOME_HOST}:/rustup:ro" \
    -v "${CARGO_HOME_HOST}:/cargo" \
    -e HOME=/tmp \
    -e RUSTUP_HOME=/rustup \
    -e CARGO_HOME=/cargo \
    -e PATH="/cargo/bin:/usr/local/bin:/usr/bin:/bin" \
    -e CC_x86_64_unknown_linux_musl=/usr/local/bin/zig-cc-x86_64-musl \
    -e AR_x86_64_unknown_linux_musl=/usr/local/bin/zig-ar \
    -e CC_aarch64_unknown_linux_musl=/usr/local/bin/zig-cc-aarch64-musl \
    -e AR_aarch64_unknown_linux_musl=/usr/local/bin/zig-ar \
    -e RUSTFLAGS="-C linker=rust-lld -C linker-flavor=ld.lld -C target-feature=+crt-static -C strip=symbols" \
    "${BUILDER_IMAGE}" \
    bash -c '
        set -euo pipefail
        echo "--> Building x86_64-unknown-linux-musl..."
        cargo build --release --locked -p sshtun-cli --target x86_64-unknown-linux-musl
        echo "--> Building aarch64-unknown-linux-musl..."
        cargo build --release --locked -p sshtun-cli --target aarch64-unknown-linux-musl
    '

BIN_X64="${ROOT_DIR}/target/x86_64-unknown-linux-musl/release/sshtun"
BIN_ARM64="${ROOT_DIR}/target/aarch64-unknown-linux-musl/release/sshtun"

echo "==> Verifying binary architectures and static linkage:"
file "${BIN_X64}"
file "${BIN_ARM64}"

echo "==> Packaging .deb and .rpm via nFPM (x86_64 + arm64)..."
chmod +x "${ROOT_DIR}/packaging/nfpm/scripts/"*.sh

render_nfpm() {
    local arch="$1"
    local bin="$2"
    local out_yaml="$3"
    sed \
        -e "s|\${SSHTUN_VERSION}|${VERSION}|g" \
        -e "s|\${SSHTUN_ARCH}|${arch}|g" \
        -e "s|\${SSHTUN_BIN}|${bin}|g" \
        "${ROOT_DIR}/packaging/nfpm/sshtun.yaml" > "${out_yaml}"
}

TMP_NFPM_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_NFPM_DIR}"' EXIT

(
    cd "${ROOT_DIR}"
    render_nfpm "amd64" "${BIN_X64}" "${TMP_NFPM_DIR}/amd64.yaml"
    render_nfpm "arm64" "${BIN_ARM64}" "${TMP_NFPM_DIR}/arm64.yaml"

    nfpm package --config "${TMP_NFPM_DIR}/amd64.yaml" --packager deb --target "${DIST_DIR}/sshtun_${VERSION}_amd64.deb"
    nfpm package --config "${TMP_NFPM_DIR}/arm64.yaml" --packager deb --target "${DIST_DIR}/sshtun_${VERSION}_arm64.deb"
    nfpm package --config "${TMP_NFPM_DIR}/amd64.yaml" --packager rpm --target "${DIST_DIR}/sshtun-${VERSION}-1.x86_64.rpm"
    nfpm package --config "${TMP_NFPM_DIR}/arm64.yaml" --packager rpm --target "${DIST_DIR}/sshtun-${VERSION}-1.aarch64.rpm"
)

echo "==> Packaging static .tar.gz archives..."
tar -C "$(dirname "${BIN_X64}")" -czf "${DIST_DIR}/sshtun-${VERSION}-x86_64-unknown-linux-musl.tar.gz" sshtun
tar -C "$(dirname "${BIN_ARM64}")" -czf "${DIST_DIR}/sshtun-${VERSION}-aarch64-unknown-linux-musl.tar.gz" sshtun

echo "==> Generating SHA256SUMS..."
(cd "${DIST_DIR}" && sha256sum sshtun_* sshtun-* > SHA256SUMS)
ls -lh "${DIST_DIR}"
cat "${DIST_DIR}/SHA256SUMS"
