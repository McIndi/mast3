#!/bin/sh
# Start the host of the tests: the password of `mast` (MAST_PASSWORD),
# new host keys, NGINX if the tests configured it, and sshd on 2222.
set -e
echo "mast:${MAST_PASSWORD}" | chpasswd
ssh-keygen -A >/dev/null
cat > /etc/ssh/sshd_config.d/mast.conf <<CONF
Port 2222
PasswordAuthentication yes
PermitRootLogin no
CONF
exec /usr/sbin/sshd -D -e
