#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
COMPOSE_DIR="${ROOT_DIR}/ci/docker-probe"
KEEP_CONTAINERS=0
EXTRA_ARGS=()

for arg in "$@"; do
  case "${arg}" in
    --keep) KEEP_CONTAINERS=1 ;;
    *) EXTRA_ARGS+=("${arg}") ;;
  esac
done

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fjord-docker-probe.XXXXXX")"
KEYS_DIR="${WORK_DIR}/keys"
OUT_DIR="${WORK_DIR}/out"
KNOWN_HOSTS="${WORK_DIR}/known_hosts"
mkdir -p "${KEYS_DIR}" "${OUT_DIR}"
chmod 700 "${WORK_DIR}" "${KEYS_DIR}"

cleanup() {
  if [[ "${KEEP_CONTAINERS}" -eq 0 ]]; then
    docker compose -f "${COMPOSE_DIR}/docker-compose.yml" down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

# Generate fresh ephemeral credentials & keys (zero static secrets).
FJORD_DOCKER_PASS="$(openssl rand -hex 12)"
FJORD_DOCKER_PROXY_PASS="$(openssl rand -hex 12)"
export FJORD_DOCKER_PASS FJORD_DOCKER_PROXY_PASS
export FJORD_DOCKER_KEYS_DIR="${KEYS_DIR}"
export FJORD_DOCKER_OUT_DIR="${OUT_DIR}"

ssh-keygen -q -t ed25519 -N "" -C "fjord-probe-ca" -f "${KEYS_DIR}/ca_ed25519"
ssh-keygen -q -t ed25519 -N "" -C "fjord-probe-client" -f "${KEYS_DIR}/client_ed25519"
for role in openssh bastion internal openssh-netem ubuntu-mcp; do
  ssh-keygen -q -t ed25519 -N "" -C "fjord-${role}" -f "${KEYS_DIR}/${role}_host_ed25519_key"
done

# Sign an OpenSSH Host Certificate for the primary `openssh` container.
ssh-keygen -q -s "${KEYS_DIR}/ca_ed25519" \
  -I "fjord-docker-openssh-cert" \
  -h \
  -n "127.0.0.1,localhost,openssh" \
  -V "-5m:+1h" \
  "${KEYS_DIR}/openssh_host_ed25519_key.pub"

echo "==> Building & starting Fjord Docker interop lab (OpenSSH, Bastion->Internal, Dropbear, HTTP/SOCKS5 Proxy, tc netem, Ubuntu 26.04 sudo-rs MCP)"
docker compose --progress=quiet -f "${COMPOSE_DIR}/docker-compose.yml" build openssh ubuntu-mcp
docker compose --progress=quiet -f "${COMPOSE_DIR}/docker-compose.yml" up -d --wait

# Build isolated known_hosts file covering all containers without touching ~/.ssh/known_hosts.
CA_PUB="$(awk '{print $1 " " $2}' "${KEYS_DIR}/ca_ed25519.pub")"
OPENSSH_PUB="$(awk '{print $1 " " $2}' "${KEYS_DIR}/openssh_host_ed25519_key.pub")"
BASTION_PUB="$(awk '{print $1 " " $2}' "${KEYS_DIR}/bastion_host_ed25519_key.pub")"
INTERNAL_PUB="$(awk '{print $1 " " $2}' "${KEYS_DIR}/internal_host_ed25519_key.pub")"
NETEM_PUB="$(awk '{print $1 " " $2}' "${KEYS_DIR}/openssh-netem_host_ed25519_key.pub")"
UBUNTU_MCP_PUB="$(awk '{print $1 " " $2}' "${KEYS_DIR}/ubuntu-mcp_host_ed25519_key.pub")"
DROPBEAR_PUB="$(cat "${OUT_DIR}/dropbear_host.pub")"

cat > "${KNOWN_HOSTS}" <<EOF
@cert-authority [127.0.0.1]:22211 ${CA_PUB}
@cert-authority openssh ${CA_PUB}
openssh ${OPENSSH_PUB}
[127.0.0.1]:22212 ${BASTION_PUB}
internal ${INTERNAL_PUB}
[127.0.0.1]:22213 ${DROPBEAR_PUB}
[127.0.0.1]:22216 ${NETEM_PUB}
[127.0.0.1]:22217 ${UBUNTU_MCP_PUB}
EOF
chmod 600 "${KNOWN_HOSTS}"

export FJORD_DOCKER_USER="probe"
export FJORD_DOCKER_KNOWN_HOSTS="${KNOWN_HOSTS}"
export FJORD_DOCKER_CLIENT_KEY="${KEYS_DIR}/client_ed25519"
export FJORD_DOCKER_OPENSSH_PORT="22211"
export FJORD_DOCKER_BASTION_PORT="22212"
export FJORD_DOCKER_DROPBEAR_PORT="22213"
export FJORD_DOCKER_HTTP_PROXY_PORT="22214"
export FJORD_DOCKER_SOCKS5_PROXY_PORT="22215"
export FJORD_DOCKER_NETEM_PORT="22216"
export FJORD_DOCKER_UBUNTU_MCP_PORT="22217"
export FJORD_DOCKER_PROXY_USER="fjordproxy"

CARGO_FEATURES="fjord-app/probe"
if [[ "$(uname -s)" == "Darwin" ]]; then
  if ! xcrun -sdk macosx metal -v >/dev/null 2>&1; then
    CARGO_FEATURES="${CARGO_FEATURES},fjord-app/runtime-shaders"
  fi
fi

echo "==> Running Fjord headless Docker interop + chaos probe"
cd "${ROOT_DIR}"
cargo run --locked -p fjord-app \
  --features "${CARGO_FEATURES}" \
  -- --probe --mode=docker \
  ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
