#!/bin/sh
set -eu

ssh-keygen -A

if [ -f /etc/sshtun-keys/authorized_keys ]; then
    mkdir -p /home/testuser/.ssh
    cp /etc/sshtun-keys/authorized_keys /home/testuser/.ssh/authorized_keys
    chown -R testuser:testuser /home/testuser/.ssh
    chmod 700 /home/testuser/.ssh
    chmod 600 /home/testuser/.ssh/authorized_keys
fi

exec /usr/sbin/sshd -D -e
