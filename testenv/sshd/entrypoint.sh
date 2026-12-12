#!/bin/sh
# Sets the dummy password of user `sesa` from $SSH_TEST_PASSWORD and runs sshd on 127.0.0.1:18022.
set -eu
: "${SSH_TEST_PASSWORD:?SSH_TEST_PASSWORD missing}"
echo "sesa:${SSH_TEST_PASSWORD}" | chpasswd >/dev/null 2>&1
ssh-keygen -A >/dev/null
exec /usr/sbin/sshd -D -e -o ListenAddress=127.0.0.1 -p 18022
