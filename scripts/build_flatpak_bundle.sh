#!/usr/bin/env bash
set -euo pipefail

# Build a self-contained single-file Flatpak bundle (.flatpak) for Linux Desktop (x86_64 or aarch64).
# Vendors Cargo dependencies offline into a temporary staging workspace so the Flatpak build runs
# completely offline inside the GNOME SDK sandbox.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${SSHTUN_VERSION:-0.1.0}"
DIST_DIR="${SSHTUN_DIST_DIR:-${ROOT_DIR}/dist}"
ARCH="${SSHTUN_FLATPAK_ARCH:-$(uname -m)}"

case "${ARCH}" in
    x86_64|amd64) FLATPAK_ARCH="x86_64" ;;
    aarch64|arm64) FLATPAK_ARCH="aarch64" ;;
    *)
        echo "error: unsupported Flatpak architecture '${ARCH}'" >&2
        exit 1
        ;;
esac

for tool in flatpak flatpak-builder cargo; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "error: required tool '${tool}' not found in PATH" >&2
        exit 1
    fi
done

mkdir -p "${DIST_DIR}"
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

echo "==> [1/4] Staging workspace and vendoring Cargo dependencies for offline Flatpak build..."
WORK_SRC="${STAGE_DIR}/src"
mkdir -p "${WORK_SRC}"
tar -C "${ROOT_DIR}" \
    --exclude='./target' \
    --exclude='./dist' \
    --exclude='./.git' \
    --exclude='./apps' \
    -cf - . | tar -C "${WORK_SRC}" -xf -

mkdir -p "${WORK_SRC}/.cargo" "${WORK_SRC}/cargo"
(
    cd "${WORK_SRC}"
    cargo vendor --locked --quiet vendor >/dev/null
    cat > .cargo/config.toml <<'EOF'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "/run/build/sshtun/vendor"
EOF
    cp .cargo/config.toml cargo/config.toml
)

echo "==> [2/4] Preparing Flatpak manifest for arch=${FLATPAK_ARCH}..."
MANIFEST_STAGE="${WORK_SRC}/packaging/flatpak/io.github.sshtun.SSHTun.yml"
REPO_DIR="${STAGE_DIR}/ostree-repo"
BUILD_DIR="${STAGE_DIR}/build-dir"

echo "==> [3/4] Running flatpak-builder (org.gnome.Sdk 51 + rust-stable)..."
flatpak-builder \
    --force-clean \
    --disable-rofiles-fuse \
    --user \
    --install-deps-from=flathub \
    --arch="${FLATPAK_ARCH}" \
    --repo="${REPO_DIR}" \
    "${BUILD_DIR}" \
    "${MANIFEST_STAGE}"

echo "==> [4/4] Exporting single-file Flatpak bundle..."
BUNDLE_OUT="${DIST_DIR}/sshtun-desktop-${VERSION}-${FLATPAK_ARCH}.flatpak"
flatpak build-bundle \
    --arch="${FLATPAK_ARCH}" \
    "${REPO_DIR}" \
    "${BUNDLE_OUT}" \
    io.github.sshtun.SSHTun

ls -lh "${BUNDLE_OUT}"
