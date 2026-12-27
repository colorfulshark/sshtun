#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="${ROOT_DIR}/tests/docker/docker-compose.yml"

cleanup() {
    echo "==> Tearing down Docker integration test stack..."
    docker compose -f "${COMPOSE_FILE}" down --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> Generating ephemeral SSH keys..."
bash "${ROOT_DIR}/tests/docker/setup_keys.sh"

echo "==> Building and starting Docker multi-container topology..."
docker compose -f "${COMPOSE_FILE}" up -d --build --wait 2>/dev/null || docker compose -f "${COMPOSE_FILE}" up -d --build

echo "==> Waiting for bastion SSH (127.0.0.1:2222) and local-allowed (172.30.30.10:9000)..."
for i in $(seq 1 30); do
    if (echo >/dev/tcp/127.0.0.1/2222) 2>/dev/null && (echo >/dev/tcp/172.30.30.10/9000) 2>/dev/null; then
        break
    fi
    sleep 0.5
done

echo "==> Running unit tests..."
cargo test --manifest-path "${ROOT_DIR}/Cargo.toml" --test unit_core

echo "==> Running Docker end-to-end integration tests..."
SSHTUN_E2E_KEY_DIR="${ROOT_DIR}/tests/docker/.generated" \
    cargo test --manifest-path "${ROOT_DIR}/Cargo.toml" --test docker_e2e -- --ignored --test-threads=1 --nocapture

echo "==> All Phase 1 tests passed!"
