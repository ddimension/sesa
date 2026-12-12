# Minimal OpenSSH server for the sesa test environment (sshpass, ssh-agent and relay tests, the ssh client for the relay ssh-agent test (R1c); the relay test forwards a unix socket with `ssh -R`). Dummy data only.
# Public-key login: /ssh-auth/authorized_keys is the host file .testenv/ssh/authorized_keys, written by
# `seed` (public half of the throwaway key in the vault item testenv-ssh-key); read at every login.
FROM alpine:3.22
RUN apk add --no-cache openssh-server openssh-client-default \
 && adduser -D -s /bin/sh sesa \
 && printf '%s\n' \
      'PermitRootLogin no' \
      'PasswordAuthentication yes' \
      'KbdInteractiveAuthentication no' \
      'PubkeyAuthentication yes' \
      'AuthorizedKeysFile /ssh-auth/authorized_keys' \
      'StrictModes no' \
      'AllowUsers sesa' \
      'AllowTcpForwarding yes' \
      'AllowStreamLocalForwarding yes' \
      'StreamLocalBindUnlink yes' \
      'UsePAM no' \
      'PrintMotd no' \
      'LogLevel ERROR' > /etc/ssh/sshd_config.d/sesa.conf
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
