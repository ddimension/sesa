# Minimal OpenSSH server for the sesa test environment (sshpass tests). Dummy data only.
FROM alpine:3.22
RUN apk add --no-cache openssh-server \
 && adduser -D -s /bin/sh sesa \
 && printf '%s\n' \
      'PermitRootLogin no' \
      'PasswordAuthentication yes' \
      'KbdInteractiveAuthentication no' \
      'PubkeyAuthentication no' \
      'AllowUsers sesa' \
      'UsePAM no' \
      'PrintMotd no' \
      'LogLevel ERROR' > /etc/ssh/sshd_config.d/sesa.conf
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
