#!/usr/bin/env bash
set -euo pipefail

PROBE_USER="${PROBE_USER:-probe}"
PROBE_PASS="${PROBE_PASS:?PROBE_PASS is required}"

for u in "${PROBE_USER}" fishprobe nopassprobe; do
  echo "${u}:${PROBE_PASS}" | chpasswd
  install -d -m 700 -o "${u}" -g "${u}" "/home/${u}/.ssh"
  if [[ -f /run/probe-keys/client_ed25519.pub ]]; then
    install -m 600 -o "${u}" -g "${u}" \
      /run/probe-keys/client_ed25519.pub \
      "/home/${u}/.ssh/authorized_keys"
  fi
done

printf 'nopassprobe ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/nopassprobe
chmod 0440 /etc/sudoers.d/nopassprobe

# Seed root-owned test config and a symlink pointing to `/etc/shadow` for MCP security probes.
printf 'initial-root-config\n' > /etc/fjord-mcp-test.conf
chown root:root /etc/fjord-mcp-test.conf
chmod 0644 /etc/fjord-mcp-test.conf
ln -sf /etc/shadow /tmp/fjord-mcp-symlink

HOST_KEY_SRC="/run/probe-keys/ubuntu-mcp_host_ed25519_key"
HOST_KEY_DST="/etc/ssh/ssh_host_ed25519_key"
install -m 600 "${HOST_KEY_SRC}" "${HOST_KEY_DST}"
install -m 644 "${HOST_KEY_SRC}.pub" "${HOST_KEY_DST}.pub"

cat > /etc/ssh/sshd_config <<EOF
Port 22
AddressFamily any
ListenAddress 0.0.0.0
HostKey ${HOST_KEY_DST}
PermitRootLogin no
PasswordAuthentication yes
PubkeyAuthentication yes
KbdInteractiveAuthentication no
UseDNS no
AllowTcpForwarding yes
GatewayPorts no
Subsystem sftp internal-sftp
LogLevel INFO
EOF

exec /usr/sbin/sshd -D -e -f /etc/ssh/sshd_config
