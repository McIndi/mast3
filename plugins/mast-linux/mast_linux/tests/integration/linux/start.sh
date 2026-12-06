#!/bin/sh
# Start the host of the tests: the passwords of `mast` and `admin`
# (MAST_PASSWORD), new host keys, NGINX if the tests configured it, and
# sshd on 2222.
set -e
printf 'mast:%s\nadmin:%s\n' "${MAST_PASSWORD}" "${MAST_PASSWORD}" | chpasswd
ssh-keygen -A >/dev/null
mkdir -p /run/sshd
cat > /etc/ssh/sshd_config.d/mast.conf <<CONF
Port 2222
PasswordAuthentication yes
PermitRootLogin no
CONF
exec /usr/sbin/sshd -D -e
