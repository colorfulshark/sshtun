#!/bin/sh
set -e

# Stop and disable service on removal (Debian: "remove", RPM: $1 = 0)
if [ "$1" = "remove" ] || [ "$1" = "0" ]; then
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl stop sshtun.service >/dev/null 2>&1 || true
        systemctl disable sshtun.service >/dev/null 2>&1 || true
    fi
fi
