#!/bin/sh
set -e

if ! getent group sshtun >/dev/null 2>&1; then
    groupadd --system sshtun 2>/dev/null || addgroup --system sshtun 2>/dev/null || true
fi

if ! getent passwd sshtun >/dev/null 2>&1; then
    NOLOGIN="/usr/sbin/nologin"
    [ -x "$NOLOGIN" ] || NOLOGIN="/sbin/nologin"
    [ -x "$NOLOGIN" ] || NOLOGIN="/bin/false"
    useradd --system --gid sshtun --home-dir /var/lib/sshtun --no-create-home --shell "$NOLOGIN" sshtun 2>/dev/null \
        || adduser --system --ingroup sshtun --home /var/lib/sshtun --no-create-home --shell "$NOLOGIN" sshtun 2>/dev/null \
        || true
fi

mkdir -p /etc/sshtun/keys /var/lib/sshtun
chown root:sshtun /etc/sshtun /etc/sshtun/keys
chmod 0750 /etc/sshtun /etc/sshtun/keys
if [ -f /etc/sshtun/config.toml ]; then
    chown root:sshtun /etc/sshtun/config.toml
    chmod 0640 /etc/sshtun/config.toml
fi
chown sshtun:sshtun /var/lib/sshtun
chmod 0750 /var/lib/sshtun

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
