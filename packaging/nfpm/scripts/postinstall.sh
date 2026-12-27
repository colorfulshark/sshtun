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

mkdir -p /etc/sshtun/keys /etc/sshtun/conf.d /var/lib/sshtun
chown sshtun:sshtun /etc/sshtun /var/lib/sshtun
chown root:sshtun /etc/sshtun/keys /etc/sshtun/conf.d
chmod 0750 /etc/sshtun /etc/sshtun/keys /etc/sshtun/conf.d /var/lib/sshtun
if [ -f /etc/sshtun/config.toml ]; then
    chown sshtun:sshtun /etc/sshtun/config.toml
    chmod 0640 /etc/sshtun/config.toml
fi

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    # On package upgrade, smoothly restart sshtun.service only if it is already running.
    if systemctl is-active --quiet sshtun.service 2>/dev/null; then
        systemctl try-restart sshtun.service >/dev/null 2>&1 || true
    fi
fi
