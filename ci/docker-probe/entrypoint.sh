#!/usr/bin/env bash
set -euo pipefail

ROLE="${PROBE_ROLE:?PROBE_ROLE is required}"
PROBE_USER="${PROBE_USER:-probe}"
PROBE_PASS="${PROBE_PASS:?PROBE_PASS is required}"

echo "${PROBE_USER}:${PROBE_PASS}" | chpasswd

install -d -m 700 -o "${PROBE_USER}" -g "${PROBE_USER}" "/home/${PROBE_USER}/.ssh"
if [[ -f /run/probe-keys/client_ed25519.pub ]]; then
  install -m 600 -o "${PROBE_USER}" -g "${PROBE_USER}" \
    /run/probe-keys/client_ed25519.pub \
    "/home/${PROBE_USER}/.ssh/authorized_keys"
fi

# Seed a deterministic test fixture tree for SFTP/shell probes.
install -d -m 755 -o "${PROBE_USER}" -g "${PROBE_USER}" "/home/${PROBE_USER}/probe-work"
printf 'FJORD_DOCKER_SEED_OK\n' > "/home/${PROBE_USER}/probe-work/seed.txt"
chown "${PROBE_USER}:${PROBE_USER}" "/home/${PROBE_USER}/probe-work/seed.txt"

case "${ROLE}" in
  openssh|bastion|internal|openssh-netem)
    HOST_KEY_SRC="/run/probe-keys/${ROLE}_host_ed25519_key"
    HOST_KEY_DST="/etc/ssh/ssh_host_ed25519_key"
    install -m 600 "${HOST_KEY_SRC}" "${HOST_KEY_DST}"
    install -m 644 "${HOST_KEY_SRC}.pub" "${HOST_KEY_DST}.pub"

    CERT_LINE=""
    if [[ -f "${HOST_KEY_SRC}-cert.pub" ]]; then
      install -m 644 "${HOST_KEY_SRC}-cert.pub" "${HOST_KEY_DST}-cert.pub"
      CERT_LINE="HostCertificate ${HOST_KEY_DST}-cert.pub"
    fi

    cat > /etc/ssh/sshd_config <<EOF
Port 22
AddressFamily any
ListenAddress 0.0.0.0
HostKey ${HOST_KEY_DST}
${CERT_LINE}
PermitRootLogin no
PasswordAuthentication yes
PubkeyAuthentication yes
KbdInteractiveAuthentication no
UseDNS no
AllowTcpForwarding yes
AllowAgentForwarding yes
GatewayPorts no
AcceptEnv LANG LC_* COLORTERM FJORD_*
Subsystem sftp /usr/lib/ssh/sftp-server
LogLevel INFO
EOF

    if [[ "${ROLE}" == "openssh-netem" ]]; then
      if tc qdisc replace dev eth0 root netem delay 80ms 15ms loss 1% 2>/dev/null; then
        echo "[openssh-netem] Applied tc netem: delay 80ms +-15ms, loss 1%"
      else
        echo "[openssh-netem] WARN: tc netem unavailable in kernel; running without netem"
      fi
    fi

    exec /usr/sbin/sshd -D -e -f /etc/ssh/sshd_config
    ;;

  dropbear)
    rm -f /etc/dropbear/dropbear_ed25519_host_key
    dropbearkey -t ed25519 -f /etc/dropbear/dropbear_ed25519_host_key >/dev/null
    mkdir -p /run/probe-out
    dropbearkey -y -f /etc/dropbear/dropbear_ed25519_host_key \
      | awk '/^ssh-ed25519 /{print $1 " " $2}' > /run/probe-out/dropbear_host.pub
    exec dropbear -F -E -p 22 -r /etc/dropbear/dropbear_ed25519_host_key
    ;;

  proxy)
    PROXY_USER="${PROXY_USER:-fjordproxy}"
    PROXY_PASS="${PROXY_PASS:?PROXY_PASS is required}"
    echo "${PROXY_USER}:${PROXY_PASS}" | chpasswd

    cat > /etc/tinyproxy/tinyproxy.conf <<EOF
User nobody
Group nobody
Port 8888
Listen 0.0.0.0
Timeout 60
LogLevel Notice
MaxClients 64
Allow 0.0.0.0/0
ConnectPort 22
BasicAuth ${PROXY_USER} ${PROXY_PASS}
EOF

    cat > /etc/sockd.conf <<EOF
logoutput: stderr
internal: 0.0.0.0 port = 1080
external: eth0
clientmethod: none
socksmethod: username
user.privileged: root
user.notprivileged: nobody
client pass {
  from: 0.0.0.0/0 to: 0.0.0.0/0
  log: error
}
socks pass {
  from: 0.0.0.0/0 to: 0.0.0.0/0
  socksmethod: username
  log: error
}
EOF

    sockd -f /etc/sockd.conf &
    SOCKD_PID=$!
    tinyproxy -d -c /etc/tinyproxy/tinyproxy.conf &
    TINYPROXY_PID=$!

    trap 'kill "${SOCKD_PID}" "${TINYPROXY_PID}" 2>/dev/null || true' EXIT TERM INT
    wait -n "${SOCKD_PID}" "${TINYPROXY_PID}"
    ;;

  *)
    echo "Unknown PROBE_ROLE: ${ROLE}" >&2
    exit 2
    ;;
esac
