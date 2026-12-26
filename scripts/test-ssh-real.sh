#!/usr/bin/env bash
# Runs the ignored real-OpenSSH test of ssh_exec (crates/sesa-client/tests/ssh_exec_real.rs) against a
# real sshd in a throwaway Debian container (ADR 0038): first contact with a real `ssh-keyscan`,
# the sesa-managed known_hosts, a vault key through the one-shot agent, secrets over stdin and
# the facts of a real system, transfers with `scp -s` and `files` (X4), plus a password login through sesa's askpass helper (X3: a user with
# a dummy password, `sesa` mounted as `sesa-askpass`) and ssh + su as a second user with a dummy password (S1), secrets and files for su through an ACL directory that a third user cannot read (S1b; the container gets the `acl` package). The test binary is built on the host and mounted read-only; the
# container installs openssh, starts sshd on 127.0.0.1:2222 and is removed afterwards.
# Needs docker and network access (apt). Usage: scripts/test-ssh-real.sh
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/env.sh
source "$SCRIPT_DIR/env.sh"
cd "$(dirname "$SCRIPT_DIR")"

cargo build -q -p sesa-cli 2>&1 || exit 1
sesa_bin="$CARGO_TARGET_DIR/debug/sesa"
[ -x "$sesa_bin" ] || { echo "cannot find the sesa binary: $sesa_bin" >&2; exit 1; }

log="$(cargo test -p sesa-client --test ssh_exec_real --no-run 2>&1)" || { echo "$log" >&2; exit 1; }
bin="$(printf '%s\n' "$log" | sed -n 's/.*Executable tests\/ssh_exec_real\.rs (\(.*\))/\1/p' | tail -n1)"
[ -x "$bin" ] || { echo "cannot find the test binary" >&2; printf '%s\n' "$log" >&2; exit 1; }
case "$bin" in
  "$CARGO_TARGET_DIR"/*) ;;
  *) echo "unexpected test binary location: $bin" >&2; exit 1 ;;
esac

inner="$(mktemp)"
trap 'rm -f "$inner"' EXIT
cat >"$inner" <<'INNER'
#!/bin/sh
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq openssh-server openssh-client acl >/dev/null
mkdir -p /run/sshd /root/.ssh /etc/ssh/sshd_config.d
ssh-keygen -A >/dev/null
cat >/etc/ssh/sshd_config.d/sesa-test.conf <<CONF
Port 2222
ListenAddress 127.0.0.1
AuthorizedKeysFile /tmp/auth_keys
PasswordAuthentication no
PermitRootLogin prohibit-password
StrictModes no
# many short connections from 127.0.0.1 (ssh-keyscan, one ssh per call) must not be penalised
PerSourcePenalties no
MaxStartups 100:30:200
Match User sesapw
  PasswordAuthentication yes
  KbdInteractiveAuthentication no
CONF
# a user with a dummy password (password authentication is allowed for this user only)
apt-get install -y -qq passwd >/dev/null 2>&1 || true
useradd -m -s /bin/sh sesapw
echo 'sesapw:dummy-real-pw-1' | chpasswd
# the target of the su test (S1): no ssh login needed, only a password for `su - sesasu`
useradd -m -s /bin/sh sesasu
echo 'sesasu:dummy-real-su-1' | chpasswd
# a third user that must not read the su secrets directory (S1b)
useradd -m -s /bin/sh sesaother
mkdir -p /tmp/askpass-bin
ln -s "$2" /tmp/askpass-bin/sesa-askpass
: >/tmp/auth_keys
/usr/sbin/sshd -E /tmp/sshd.log
cat >/root/.ssh/config <<CONF
Host realhost
  HostName 127.0.0.1
  Port 2222
  User root
CONF
# the first test needs the root account; the password test the dummy user (UsePAM is off for
# the container's sshd: the account must not be locked, `chpasswd` above unlocked it)
# rendered templates (`files`) need a private runtime directory
mkdir -m 700 /tmp/xdg
export XDG_RUNTIME_DIR=/tmp/xdg
SESA_REAL_SSH_HOST=realhost SESA_REAL_SSH_AUTH=/tmp/auth_keys \
  SESA_REAL_PW_USER=sesapw SESA_REAL_PW=dummy-real-pw-1 SESA_REAL_SU_USER=sesasu SESA_REAL_SU_PW=dummy-real-su-1 SESA_REAL_ASKPASS=/tmp/askpass-bin/sesa-askpass \
  "$1" --ignored --nocapture --test-threads=1
INNER
chmod 755 "$inner"

# the test binary lives under the build cache; mount that tree read-only at /t
rel="${bin#"$CARGO_TARGET_DIR"/}"
# no exec: the EXIT trap must run to remove the temp script
docker run --rm \
  -v "$CARGO_TARGET_DIR:/t:ro" \
  -v "$inner:/run.sh:ro" \
  debian:trixie-slim /run.sh "/t/$rel" "/t/${sesa_bin#"$CARGO_TARGET_DIR"/}"
