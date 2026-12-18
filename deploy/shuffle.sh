#!/usr/bin/env bash
# Nullroute - Phase 2: Shuffle (SOAR)
#   - public default OpenSearch password replaced; OpenSearch kept off the host network
#   - backend (5001), HTTP UI (3001) and security UI (3002/3444) bound to localhost;
#     the LAN only sees the HTTPS UI on 3443
#   - pipelines (Tenzir) disabled: they try to bind 1514, the Wazuh agent port
#   - plain-Docker execution mode (swarm networking breaks behind a host firewall)
#   - admin account registered by this script with a generated password, so the
#     "first visitor becomes admin" setup page is never exposed
#   - admin API key generated and stored in .env for deploy/soar-link.sh
#
# Usage:
#   ./deploy/shuffle.sh            fresh install
#   ./deploy/shuffle.sh --reset    destroy the existing Shuffle stack and its data, then reinstall

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ENV_FILE="$REPO_ROOT/.env"

info() { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

RESET=false
[[ "${1:-}" == "--reset" ]] && RESET=true

[[ -f "$ENV_FILE" ]] || die ".env not found. Run ./deploy/wazuh.sh first."
chmod 600 "$ENV_FILE"
for var in SHUFFLE_VERSION SHUFFLE_ADMIN_USER SHUFFLE_ADMIN_PASSWORD SHUFFLE_OPENSEARCH_PASSWORD SHUFFLE_API_KEY; do
  grep -q "^$var=" "$ENV_FILE" || echo "$var=" >> "$ENV_FILE"
done
set -a
# shellcheck source=/dev/null
source "$ENV_FILE"
set +a

SHUFFLE_VERSION="${SHUFFLE_VERSION:-2.3.0}"
SHUFFLE_ADMIN_USER="${SHUFFLE_ADMIN_USER:-nullroute-admin}"
STACK_DIR="${NULLROUTE_STACK_DIR:-$HOME/nullroute-stack}"
SHUFFLE_DIR="$STACK_DIR/shuffle"
HOST_IP="${NULLROUTE_HOST_IP:-$(hostname -I | awk '{print $1}')}"
BACKEND="http://127.0.0.1:5001"

gen_pw() {
  local p
  while true; do
    p="$(openssl rand -base64 48)"
    p="${p//[^A-Za-z0-9]/}"
    p="${p:0:11}.${p:11:11}"
    if [[ ${#p} -eq 23 && $p =~ [A-Z] && $p =~ [a-z] && $p =~ [0-9] ]]; then
      printf '%s' "$p"; return
    fi
  done
}
set_env() { sed -i "s|^$1=.*|$1=$2|" "$ENV_FILE"; }
json_get() { python3 -c 'import sys,json
d=json.load(sys.stdin)
for k in sys.argv[1].split("."):
    d = d[int(k)] if isinstance(d, list) else (d or {}).get(k)
print("" if d is None else d)' "$1"; }

# ------------------------------------------------------------- preflight ---
info "Preflight checks"
for cmd in docker git openssl curl python3; do
  command -v "$cmd" >/dev/null || die "'$cmd' is not installed"
done
docker info >/dev/null 2>&1 || die "Cannot talk to Docker. Is your user in the docker group?"
if [[ ! -d "$SHUFFLE_DIR" ]]; then
  for port in 3443 5001; do
    [[ "$(ss -ltnH "( sport = :$port )")" == *LISTEN* ]] && die "Port $port is already in use."
  done
fi
ok "Preflight passed"

# ----------------------------------------------------------------- reset ---
if [[ -d "$SHUFFLE_DIR" ]]; then
  if $RESET; then
    warn "--reset: removing the existing Shuffle stack AND its data"
    (cd "$SHUFFLE_DIR" && docker compose down -v) || true
    sudo rm -rf "$SHUFFLE_DIR"
    set_env SHUFFLE_API_KEY ""; SHUFFLE_API_KEY=""
  else
    die "$SHUFFLE_DIR already exists. Re-run with --reset to wipe and redeploy."
  fi
fi

# ------------------------------------------------------------- secrets ---
for var in SHUFFLE_ADMIN_PASSWORD SHUFFLE_OPENSEARCH_PASSWORD; do
  if [[ -z "${!var:-}" ]]; then printf -v "$var" '%s' "$(gen_pw)"; set_env "$var" "${!var}"; fi
done
set_env SHUFFLE_VERSION "$SHUFFLE_VERSION"
set_env SHUFFLE_ADMIN_USER "$SHUFFLE_ADMIN_USER"
ok "Secrets ready in .env"

# ---------------------------------------------------------------- fetch ---
info "Cloning Shuffle v$SHUFFLE_VERSION into $SHUFFLE_DIR"
mkdir -p "$STACK_DIR"
git clone --quiet --depth 1 -b "v$SHUFFLE_VERSION" https://github.com/Shuffle/Shuffle.git "$SHUFFLE_DIR" \
  || die "Could not clone Shuffle tag v$SHUFFLE_VERSION. Check SHUFFLE_VERSION in .env."
cd "$SHUFFLE_DIR"

# --------------------------------------------------------------- config ---
sed -i 's|StrongShufflePassword321!|'"$SHUFFLE_OPENSEARCH_PASSWORD"'|g' .env
grep -q "StrongShufflePassword321" .env && die "Default OpenSearch password still present in Shuffle .env"
printf '\n# Nullroute: pipelines start a Tenzir node that binds 1514 (Wazuh agents)\nSHUFFLE_SKIP_PIPELINES=true\nSHUFFLE_PIPELINE_ENABLED=false\n' >> .env

sed -i -E 's/-Xms[0-9]+[mg] -Xmx[0-9]+[mg]/-Xms1g -Xmx1g/' docker-compose.yml
sed -i '/^    ports:$/{N;/\n      - 9200:9200$/d}' docker-compose.yml
sed -i \
  -e 's|- "${BACKEND_PORT}:5001"|- "127.0.0.1:${BACKEND_PORT}:5001"|' \
  -e 's|- "${FRONTEND_PORT}:80"|- "127.0.0.1:${FRONTEND_PORT}:80"|' \
  -e 's|- "${SHUFFLE_SECURITY_PORT:-3002}:80"|- "127.0.0.1:${SHUFFLE_SECURITY_PORT:-3002}:80"|' \
  -e 's|- "${SHUFFLE_SECURITY_PORT_HTTPS:-3444}:443"|- "127.0.0.1:${SHUFFLE_SECURITY_PORT_HTTPS:-3444}:443"|' \
  -e 's|- SHUFFLE_SWARM_CONFIG=run|- SHUFFLE_SWARM_CONFIG=off|' \
  docker-compose.yml

grep -q -- "-Xms1g -Xmx1g" docker-compose.yml        || die "Could not set the Shuffle OpenSearch heap"
grep -q -- "- 9200:9200" docker-compose.yml          && die "Could not remove the OpenSearch 9200 host mapping"
[[ "$(grep -c '"127.0.0.1:' docker-compose.yml)" -ge 4 ]] || die "Could not bind Shuffle's internal ports to localhost"
grep -q -- "- SHUFFLE_SWARM_CONFIG=off" docker-compose.yml || die "Could not switch Shuffle to plain-Docker mode"
ok "Shuffle configured: OpenSearch internal (1g heap), internal ports on localhost, pipelines off, plain-Docker mode"

mkdir -p shuffle-database
sudo chown -R 1000:1000 shuffle-database

# ---------------------------------------------------------------- start ---
info "Starting Shuffle (the first run pulls ~2GB of images)"
docker compose up -d

info "Waiting for the Shuffle backend"
for i in $(seq 1 72); do
  code="$(curl -s -o /dev/null -w '%{http_code}' "$BACKEND/api/v1/getinfo" || true)"
  [[ "$code" != "000" && "$code" != "502" ]] && break
  sleep 5
  (( i == 72 )) && die "Shuffle backend not ready after 6 minutes. Check: docker compose logs backend"
done
sleep 10
ok "Shuffle backend up"

# ---------------------------------------------------------------- admin ---
info "Registering the Shuffle admin account"
creds="$(python3 -c 'import json,sys; print(json.dumps({"username":sys.argv[1],"password":sys.argv[2]}))' \
  "$SHUFFLE_ADMIN_USER" "$SHUFFLE_ADMIN_PASSWORD")"
resp="$(curl -s -X POST "$BACKEND/api/v1/register" -H "Content-Type: application/json" -d "$creds")"
if [[ "$(json_get success <<<"$resp")" == "True" ]]; then
  ok "Admin '$SHUFFLE_ADMIN_USER' registered (the open setup page is now closed)"
elif [[ "$resp" == *"Users already exist"* ]]; then
  warn "An admin already exists; logging in with the credentials from .env"
else
  die "Admin registration failed: $resp"
fi

JAR="$(mktemp)"; trap 'rm -f "$JAR"' EXIT
resp="$(curl -s -c "$JAR" -X POST "$BACKEND/api/v1/login" -H "Content-Type: application/json" -d "$creds")"
[[ "$(json_get success <<<"$resp")" == "True" ]] || die "Login failed for '$SHUFFLE_ADMIN_USER': $resp"

resp="$(curl -s -b "$JAR" "$BACKEND/api/v1/users/generateapikey")"
SHUFFLE_API_KEY="$(json_get apikey <<<"$resp")"
[[ -n "$SHUFFLE_API_KEY" ]] || die "Could not generate a Shuffle API key: $resp"
set_env SHUFFLE_API_KEY "$SHUFFLE_API_KEY"

code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $SHUFFLE_API_KEY" "$BACKEND/api/v1/workflows")"
[[ "$code" == "200" ]] || die "Shuffle rejected the new API key (HTTP $code)"
ok "Admin API key generated and verified (SHUFFLE_API_KEY in .env)"

# ------------------------------------------------------------- verify ---
info "Checking the workflow worker (30s)"
sleep 30
routes="$(docker logs shuffle-orborus --since 30s 2>&1 | grep -ci 'no route to host' || true)"
tenzir="$(docker logs shuffle-orborus --since 30s 2>&1 | grep -ci 'Failed to start Tenzir' || true)"
[[ "$routes" == "0" ]] || die "Orborus cannot reach the backend ('no route to host'). Check: docker logs shuffle-orborus"
[[ "$tenzir" == "0" ]] || die "Orborus is still trying to start Tenzir. Check SHUFFLE_SKIP_PIPELINES in $SHUFFLE_DIR/.env"
ok "Worker healthy: reaches the backend, no pipeline container"

cat <<EOF

$(printf '\033[1;32m')Shuffle is up and hardened.$(printf '\033[0m')

  URL       : https://$HOST_IP:3443   (user: $SHUFFLE_ADMIN_USER, password: SHUFFLE_ADMIN_PASSWORD in .env)
  Stack dir : $SHUFFLE_DIR   (outside the repo, never committed)

Next: ./deploy/soar-link.sh

EOF
