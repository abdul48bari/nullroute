#!/usr/bin/env bash
# Nullroute - Phase 1
# Deploys a hardened Wazuh single-node stack (manager, indexer, dashboard) in Docker:
#   - every default credential replaced with generated secrets
#   - indexer (9200) and API (55000) reachable from this host only
#   - endpoints need an enrollment password to join
#   - agent groups ("windows", "linux") with centrally managed config
#   - Nullroute tamper rules (agent stopped / disconnected)
# and verifies each of these before finishing.
#
# Usage:
#   ./deploy/wazuh.sh            fresh install
#   ./deploy/wazuh.sh --reset    destroy the existing Nullroute Wazuh stack and data, then reinstall

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ENV_FILE="$REPO_ROOT/.env"
ENV_EXAMPLE="$REPO_ROOT/.env.example"
GROUPS_DIR="$SCRIPT_DIR/agent-groups"
RULES_FILE="$SCRIPT_DIR/rules/nullroute_rules.xml"

info() { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

RESET=false
[[ "${1:-}" == "--reset" ]] && RESET=true

# ---------------------------------------------------------------- config ---
[[ -f "$ENV_FILE" ]] || { [[ -f "$ENV_EXAMPLE" ]] || die ".env.example not found in $REPO_ROOT"; cp "$ENV_EXAMPLE" "$ENV_FILE"; }
chmod 600 "$ENV_FILE"
# Older .env files may predate a variable; add any that are missing.
for var in WAZUH_ADMIN_PASSWORD WAZUH_API_PASSWORD WAZUH_ENROLLMENT_PASSWORD; do
  grep -q "^$var=" "$ENV_FILE" || echo "$var=" >> "$ENV_FILE"
done
set -a
# shellcheck source=/dev/null
source "$ENV_FILE"
set +a

WAZUH_VERSION="${WAZUH_VERSION:-4.14.11}"
WAZUH_INDEXER_HEAP="${WAZUH_INDEXER_HEAP:-4g}"
STACK_DIR="${NULLROUTE_STACK_DIR:-$HOME/nullroute-stack}"
WAZUH_DIR="$STACK_DIR/wazuh-docker"
HOST_IP="${NULLROUTE_HOST_IP:-$(hostname -I | awk '{print $1}')}"

# Random secret: 22 alphanumerics plus a '.', guaranteed upper, lower and digit.
# Only [A-Za-z0-9.] so it is safe inside YAML, sed and shell quoting.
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

json_field() { python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get(sys.argv[1], ""))' "$1"; }

# ------------------------------------------------------------- preflight ---
info "Preflight checks"
for cmd in docker git openssl curl python3; do
  command -v "$cmd" >/dev/null || die "'$cmd' is not installed"
done
docker compose version >/dev/null 2>&1 || die "Docker Compose plugin is not installed"
docker info >/dev/null 2>&1 || die "Cannot talk to Docker. Is your user in the docker group? (log out and back in after adding it)"
[[ -d "$GROUPS_DIR/windows" && -d "$GROUPS_DIR/linux" && -f "$RULES_FILE" ]] \
  || die "Missing deploy/agent-groups or deploy/rules. Run this from a complete copy of the repo."

mem_gb=$(( $(awk '/MemTotal/ {print $2}' /proc/meminfo) / 1024 / 1024 ))
(( mem_gb >= 12 )) || warn "Only ${mem_gb}GB RAM detected. 16GB+ is recommended for the full Nullroute stack."

map_count="$(sysctl -n vm.max_map_count)"
if (( map_count < 262144 )); then
  info "Raising vm.max_map_count to 262144 (required by OpenSearch)"
  echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-nullroute-opensearch.conf >/dev/null
  sudo sysctl --system >/dev/null
fi
ok "Preflight passed (${mem_gb}GB RAM, vm.max_map_count=$(sysctl -n vm.max_map_count))"

# ----------------------------------------------------------------- reset ---
if [[ -d "$WAZUH_DIR" ]]; then
  if $RESET; then
    warn "--reset: removing the existing Wazuh stack AND its data volumes"
    (cd "$WAZUH_DIR/single-node" && docker compose down -v) || true
    rm -rf "$WAZUH_DIR"
  else
    die "$WAZUH_DIR already exists. Re-run with --reset to wipe and redeploy."
  fi
fi

# ------------------------------------------------------------- secrets ---
for var in WAZUH_ADMIN_PASSWORD WAZUH_API_PASSWORD WAZUH_ENROLLMENT_PASSWORD; do
  if [[ -z "${!var:-}" ]]; then
    printf -v "$var" '%s' "$(gen_pw)"
    set_env "$var" "${!var}"
    ok "Generated $var (saved in .env)"
  fi
  [[ "${!var}" =~ ^[A-Za-z0-9._-]+$ ]] || die "$var in .env may only contain letters, numbers, '.', '_' and '-'"
done

# ---------------------------------------------------------------- fetch ---
info "Cloning wazuh-docker v$WAZUH_VERSION into $WAZUH_DIR"
mkdir -p "$STACK_DIR"
git clone --quiet --depth 1 -b "v$WAZUH_VERSION" https://github.com/wazuh/wazuh-docker.git "$WAZUH_DIR" \
  || die "Could not clone wazuh-docker tag v$WAZUH_VERSION. Check WAZUH_VERSION in .env."
cd "$WAZUH_DIR/single-node"

COMPOSE="docker-compose.yml"
USERS="config/wazuh_indexer/internal_users.yml"
DASH_CFG="config/wazuh_dashboard/wazuh.yml"
MGR_CFG="config/wazuh_cluster/wazuh_manager.conf"

# ---------------------------------------------------------------- certs ---
info "Generating TLS certificates"
docker compose -f generate-indexer-certs.yml run --rm generator >/dev/null
ok "Certificates generated"

# ----------------------------------------------------------------- heap ---
sed -i -E "s/-Xms[0-9]+[gGmM] -Xmx[0-9]+[gGmM]/-Xms${WAZUH_INDEXER_HEAP} -Xmx${WAZUH_INDEXER_HEAP}/" "$COMPOSE"
grep -q "Xmx${WAZUH_INDEXER_HEAP}" "$COMPOSE" || die "Could not set indexer heap in $COMPOSE"
ok "Indexer heap set to $WAZUH_INDEXER_HEAP"

# ------------------------------------------------------- network exposure ---
# The indexer (9200) and API (55000) are only used by the other containers and
# by this host. Bind them to 127.0.0.1 so the LAN can't reach them.
# (Docker-published ports bypass ufw, so binding is the reliable control.)
sed -i -E 's/^([[:space:]]*-[[:space:]]*)"?(9200|55000):(9200|55000)"?[[:space:]]*$/\1"127.0.0.1:\2:\3"/' "$COMPOSE"
grep -q '"127.0.0.1:9200:9200"' "$COMPOSE" && grep -q '"127.0.0.1:55000:55000"' "$COMPOSE" \
  || die "Could not restrict ports 9200/55000 in $COMPOSE (unexpected compose format)"
ok "Indexer and API restricted to localhost (LAN sees only 443, 1514, 1515, 514/udp)"

# ------------------------------------------------------ enrollment auth ---
sed -i 's|<use_password>no</use_password>|<use_password>yes</use_password>|' "$MGR_CFG"
grep -q "<use_password>yes</use_password>" "$MGR_CFG" || die "Could not enable enrollment password in $MGR_CFG"
ok "Enrollment password required for new agents"

# ----------------------------------------------------------- credentials ---
info "Replacing default credentials"
HASH="$(docker run --rm "wazuh/wazuh-indexer:$WAZUH_VERSION" \
  bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p "$WAZUH_ADMIN_PASSWORD" \
  | tail -1 | tr -d '\r')"
[[ "$HASH" =~ ^\$2[aby]\$ ]] || die "Password hashing failed (got: ${HASH:0:20}...)"
sed -i "/^admin:/,/hash:/ s|hash: .*|hash: \"$HASH\"|" "$USERS"
admin_block="$(grep -A1 "^admin:" "$USERS")"
[[ "$admin_block" == *"$HASH"* ]] || die "Could not write admin hash into $USERS"

# Defaults shipped by wazuh-docker. The API password lives in TWO places:
# docker-compose.yml (manager) and the dashboard's wazuh.yml.
sed -i "s/SecretPassword/$WAZUH_ADMIN_PASSWORD/g" "$COMPOSE"
sed -i "s/MyS3cr37P450r\.\*-/$WAZUH_API_PASSWORD/g" "$COMPOSE" "$DASH_CFG"

if grep -q "SecretPassword" "$COMPOSE" || grep -q "MyS3cr37P450r" "$COMPOSE" "$DASH_CFG"; then
  die "A default password is still present after replacement"
fi
ok "Default credentials replaced in compose, users and dashboard config"

# ---------------------------------------------------------------- start ---
info "Starting Wazuh (the first run pulls ~3GB of images)"
docker compose up -d

info "Waiting for the indexer to come up"
for i in $(seq 1 60); do
  code="$(curl -sk -o /dev/null -w '%{http_code}' https://localhost:9200 || true)"
  [[ "$code" != "000" ]] && break
  sleep 5
  (( i == 60 )) && die "Indexer did not start within 5 minutes. Check: docker compose logs wazuh.indexer"
done
sleep 20

# Apply the security config so the new admin hash is active.
info "Applying indexer security configuration"
IDX="$(docker compose ps -q wazuh.indexer)"
applied=false
for attempt in 1 2 3 4 5; do
  out="$(docker exec "$IDX" bash -c 'export JAVA_HOME=/usr/share/wazuh-indexer/jdk; C=/usr/share/wazuh-indexer/config; bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh -cd $C/opensearch-security/ -nhnv -cacert $C/certs/root-ca.pem -cert $C/certs/admin.pem -key $C/certs/admin-key.pem -p 9200 -icl' 2>&1 || true)"
  if [[ "$out" == *"Done with success"* ]]; then
    applied=true; break
  fi
  warn "securityadmin attempt $attempt failed, retrying in 15s"
  sleep 15
done
$applied || die "securityadmin failed. Check: docker compose logs wazuh.indexer"
ok "Security configuration applied"

# --------------------------------------------------------------- verify ---
info "Verifying credentials"
code="$(curl -sk -o /dev/null -w '%{http_code}' -u "admin:$WAZUH_ADMIN_PASSWORD" https://localhost:9200/_cluster/health)"
[[ "$code" == "200" ]] || die "Indexer rejected the new admin password (HTTP $code)"
code="$(curl -sk -o /dev/null -w '%{http_code}' -u "admin:SecretPassword" https://localhost:9200/_cluster/health)"  # gitleaks:allow (Wazuh public default; this check asserts it is REJECTED)
[[ "$code" == "401" ]] || die "The default admin password still works (HTTP $code)"
ok "Indexer: new admin password works, default password rejected"

get_token() {
  local t
  for i in $(seq 1 36); do
    t="$(curl -sk -u "wazuh-wui:$WAZUH_API_PASSWORD" -X POST "https://localhost:55000/security/user/authenticate?raw=true" || true)"
    if [[ "$t" == eyJ* ]]; then printf '%s' "$t"; return 0; fi
    sleep 5
  done
  return 1
}
TOKEN="$(get_token)" || die "Wazuh API did not accept the new API password within 3 minutes"
ok "API: new wazuh-wui password works"

api() {  # api METHOD PATH [extra curl args...]
  local method="$1" path="$2"; shift 2
  curl -sk -X "$method" "https://localhost:55000$path" -H "Authorization: Bearer $TOKEN" "$@"
}

# ----------------------------------------------------- enrollment secret ---
info "Installing the enrollment password on the manager"
MGR="$(docker compose ps -q wazuh.manager)"
printf '%s' "$WAZUH_ENROLLMENT_PASSWORD" | docker exec -i "$MGR" bash -c \
  'cat > /var/ossec/etc/authd.pass && chown root:wazuh /var/ossec/etc/authd.pass && chmod 640 /var/ossec/etc/authd.pass'
ok "Enrollment password installed"

# --------------------------------------------------------- agent groups ---
for group in windows linux; do
  resp="$(api POST /groups -H "Content-Type: application/json" -d "{\"group_id\":\"$group\"}")"
  err="$(json_field error <<<"$resp")"
  [[ "$err" == "0" || "$resp" == *"already exists"* ]] || die "Could not create agent group '$group': $resp"
  resp="$(api PUT "/groups/$group/configuration" -H "Content-Type: application/xml" --data-binary "@$GROUPS_DIR/$group/agent.conf")"
  [[ "$(json_field error <<<"$resp")" == "0" ]] || die "Could not push config for group '$group': $resp"
  ok "Agent group '$group' created with centrally managed config"
done

# --------------------------------------------------------- custom rules ---
resp="$(api PUT "/rules/files/nullroute_rules.xml?overwrite=true" -H "Content-Type: application/octet-stream" --data-binary "@$RULES_FILE")"
[[ "$(json_field error <<<"$resp")" == "0" ]] || die "Could not upload Nullroute rules: $resp"
resp="$(api GET /manager/configuration/validation)"
[[ "$resp" == *'"status": "OK"'* || "$resp" == *'"status":"OK"'* ]] || die "Manager config validation failed: $resp"
ok "Nullroute tamper rules uploaded and validated"

info "Restarting the manager to apply enrollment auth and rules"
api PUT /manager/restart >/dev/null
sleep 20
TOKEN="$(get_token)" || die "Manager did not come back after restart"
authd="$(docker exec "$MGR" /var/ossec/bin/wazuh-control status 2>/dev/null | grep -i "wazuh-authd" || true)"
[[ "$authd" == *"is running"* ]] || die "wazuh-authd is not running after restart: $authd"
ok "Manager restarted; enrollment service running with password auth"

# -------------------------------------------------------------- summary ---
cat <<EOF

$(printf '\033[1;32m')Wazuh is up and hardened.$(printf '\033[0m')

  Dashboard : https://$HOST_IP   (user: admin, password: WAZUH_ADMIN_PASSWORD in .env)
  Stack dir : $WAZUH_DIR   (outside the repo, never committed)
  Exposed   : 443 (dashboard), 1514/1515 (agents), 514/udp (syslog). 9200 and 55000 are localhost-only.

Enroll endpoints (they will ask for WAZUH_ENROLLMENT_PASSWORD from .env):
  Linux   : sudo ./scripts/enroll-linux.sh $HOST_IP <agent-name>
  Windows : (admin PowerShell)
            Set-ExecutionPolicy -Scope Process Bypass -Force
            .\\enroll-windows.ps1 -Manager $HOST_IP -AgentName <agent-name>

EOF
