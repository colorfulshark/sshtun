#!/bin/sh
set -e

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi

# Clean runtime/state directories on Debian purge (preserve on regular remove/upgrade).
if [ "$1" = "purge" ]; then
    rm -rf /var/lib/sshtun /run/sshtun || true
    rmdir /etc/sshtun/keys /etc/sshtun/conf.d /etc/sshtun 2>/dev/null || true
fi
