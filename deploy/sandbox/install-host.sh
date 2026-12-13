#!/bin/sh
# Installs the sandbox controller on the Proxmox host. Run as root from a checkout:
#   deploy/sandbox/install-host.sh FORGE_ADDRESS FORGE_PUBLIC_KEY_FILE
# The Forge's key may only run the controller, only from FORGE_ADDRESS, with no shell, forwarding or pty:
# sshd forces `sudo -n /usr/local/sbin/prometheus-sandbox`, and sudo allows that one command with no arguments.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
forge=$1
keyfile=$2
fail() { echo "$*" >&2; exit 1; }
case "$forge" in
    *[!0-9.]*|'') fail "expected an IPv4 address, got $forge" ;;
esac
# Exactly one line holding one ed25519 key. The authorized_keys line is rebuilt from its type and base64 alone,
# so nothing else in the file (a second key, options, a comment) can reach it.
[ "$(grep -c '' "$keyfile")" -eq 1 ] || fail "expected exactly one line in $keyfile"
set -- $(cat "$keyfile")
[ "${1:-}" = ssh-ed25519 ] || fail "expected an ssh-ed25519 key in $keyfile"
case "${2:-}" in
    ''|*[!A-Za-z0-9+/=]*) fail "the key in $keyfile is not base64" ;;
esac
key="ssh-ed25519 $2"
printf '%s\n' "$key" | ssh-keygen -l -f - >/dev/null || fail "ssh-keygen does not accept the key in $keyfile"
command -v sudo >/dev/null || apt-get install -y --no-install-recommends sudo
install -m 0755 -o root -g root "$here/prometheus-sandbox.py" /usr/local/sbin/prometheus-sandbox
install -m 0644 -o root -g root "$here/prometheus-sandbox-watchdog.service" "$here/prometheus-sandbox-watchdog.timer" /etc/systemd/system/
install -d -m 0700 -o root -g root /etc/prometheus-sandbox /var/lib/prometheus-sandbox
[ -f /etc/prometheus-sandbox/config.json ] || install -m 0640 -o root -g root "$here/config.example.json" /etc/prometheus-sandbox/config.json
id sandbox >/dev/null 2>&1 || useradd --system --create-home --home-dir /var/lib/prometheus-sandbox-ssh --shell /bin/sh sandbox
usermod -p '*' sandbox
printf '%s\n' 'sandbox ALL=(root) NOPASSWD: /usr/local/sbin/prometheus-sandbox ""' > /etc/sudoers.d/prometheus-sandbox
chmod 0440 /etc/sudoers.d/prometheus-sandbox
visudo -cf /etc/sudoers.d/prometheus-sandbox
home=$(getent passwd sandbox | cut -d: -f6)
install -d -m 0700 -o sandbox -g sandbox "$home/.ssh"
printf 'from="%s",restrict,command="sudo -n /usr/local/sbin/prometheus-sandbox" %s\n' "$forge" "$key" > "$home/.ssh/authorized_keys"
chown sandbox:sandbox "$home/.ssh/authorized_keys"
chmod 0600 "$home/.ssh/authorized_keys"
systemctl daemon-reload
systemctl enable --now prometheus-sandbox-watchdog.timer
echo "Installed. Pin the clean snapshot with: prometheus-sandbox pin SANDBOX SNAPSHOT"
