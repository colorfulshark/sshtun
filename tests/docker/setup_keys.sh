#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GEN_DIR="${SCRIPT_DIR}/.generated"

mkdir -p "${GEN_DIR}"
chmod 700 "${GEN_DIR}"

if [[ ! -f "${GEN_DIR}/id_ed25519" ]]; then
    ssh-keygen -t ed25519 -N "" -C "sshtun-e2e-nopass" -f "${GEN_DIR}/id_ed25519" >/dev/null
fi

if [[ ! -f "${GEN_DIR}/id_ed25519_enc" ]]; then
    ssh-keygen -t ed25519 -N "keypass123" -C "sshtun-e2e-enc" -f "${GEN_DIR}/id_ed25519_enc" >/dev/null
fi

cat "${GEN_DIR}/id_ed25519.pub" "${GEN_DIR}/id_ed25519_enc.pub" > "${GEN_DIR}/authorized_keys"
chmod 600 "${GEN_DIR}/id_ed25519" "${GEN_DIR}/id_ed25519_enc"
chmod 644 "${GEN_DIR}/authorized_keys" "${GEN_DIR}/id_ed25519.pub" "${GEN_DIR}/id_ed25519_enc.pub"

echo "Generated test SSH keys in ${GEN_DIR}"
