#!/usr/bin/env bash
# Nullroute - Phase 2: DFIR-IRIS (alert triage and case management)
#   - every placeholder secret replaced with generated values (DB, secret key, salt, admin)
#   - the demo TLS key pair shipped in the IRIS repository replaced with a new certificate
#   - HTTPS on IRIS_PORT (default 8443; 443 belongs to the Wazuh dashboard)
#   - least-privilege service account "nullroute-soar" (Analysts group) created via the API;
#     its API key is stored in .env for Shuffle
#
# Usage:
#   ./deploy/iris.sh            fresh install
#   ./deploy/iris.sh --reset    destroy the existing IRIS stack and its data, then reinstall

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
IRIS_VARS=(IRIS_VERSION IRIS_PORT IRIS_ADMIN_PASSWORD IRIS_ADMIN_API_KEY IRIS_DB_PASSWORD
           IRIS_DB_ADMIN_PASSWORD IRIS_SECRET_KEY IRIS_PASSWORD_SALT IRIS_SOAR_PASSWORD
           IRIS_SOAR_API_KEY IRIS_CUSTOMER_ID)
for var in "${IRIS_VARS[@]}"; do
  grep -q "^$var=" "$ENV_FILE" || echo "$var=" >> "$ENV_FILE"
done
set -a
# shellcheck source=/dev/null
source "$ENV_FILE"
set +a

IRIS_VERSION="${IRIS_VERSION:-2.4.29}"
IRIS_PORT="${IRIS_PORT:-8443}"
STACK_DIR="${NULLROUTE_STACK_DIR:-$HOME/nullroute-stack}"
IRIS_DIR="$STACK_DIR/iris"
HOST_IP="${NULLROUTE_HOST_IP:-$(hostname -I | awk '{print $1}')}"
BASE="https://127.0.0.1:$IRIS_PORT"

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

# Admin API call. Usage: iris_api METHOD PATH [json-body]
iris_api() {
  local method="$1" path="$2" body="${3:-}"
  if [[ -n "$body" ]]; then
    curl -sk -X "$method" "$BASE$path" -H "Authorization: Bearer $IRIS_ADMIN_API_KEY" \
      -H "Content-Type: application/json" -d "$body"
  else
    curl -sk -X "$method" "$BASE$path" -H "Authorization: Bearer $IRIS_ADMIN_API_KEY"
  fi
}

# ------------------------------------------------------------- preflight ---
info "Preflight checks"
for cmd in docker git openssl curl python3; do
  command -v "$cmd" >/dev/null || die "'$cmd' is not installed"
done
docker info >/dev/null 2>&1 || die "Cannot talk to Docker. Is your user in the docker group?"
if [[ "$(ss -ltnH "( sport = :$IRIS_PORT )")" == *LISTEN* ]] && [[ ! -d "$IRIS_DIR" ]]; then
  die "Port $IRIS_PORT is already in use. Set IRIS_PORT in .env."
fi
ok "Preflight passed"

# ----------------------------------------------------------------- reset ---
if [[ -d "$IRIS_DIR" ]]; then
  if $RESET; then
    warn "--reset: removing the existing IRIS stack AND its data volumes"
    (cd "$IRIS_DIR" && docker compose down -v) || true
    rm -rf "$IRIS_DIR"
    set_env IRIS_SOAR_API_KEY ""; IRIS_SOAR_API_KEY=""
  else
    die "$IRIS_DIR already exists. Re-run with --reset to wipe and redeploy."
  fi
fi

# ------------------------------------------------------------- secrets ---
for var in IRIS_ADMIN_PASSWORD IRIS_DB_PASSWORD IRIS_DB_ADMIN_PASSWORD IRIS_SOAR_PASSWORD; do
  if [[ -z "${!var:-}" ]]; then printf -v "$var" '%s' "$(gen_pw)"; set_env "$var" "${!var}"; fi
done
[[ -n "${IRIS_ADMIN_API_KEY:-}" ]] || { IRIS_ADMIN_API_KEY="$(openssl rand -hex 32)"; set_env IRIS_ADMIN_API_KEY "$IRIS_ADMIN_API_KEY"; }
[[ -n "${IRIS_SECRET_KEY:-}" ]]    || { IRIS_SECRET_KEY="$(openssl rand -hex 32)";    set_env IRIS_SECRET_KEY "$IRIS_SECRET_KEY"; }
[[ -n "${IRIS_PASSWORD_SALT:-}" ]] || { IRIS_PASSWORD_SALT="$(openssl rand -hex 16)"; set_env IRIS_PASSWORD_SALT "$IRIS_PASSWORD_SALT"; }
set_env IRIS_VERSION "$IRIS_VERSION"; set_env IRIS_PORT "$IRIS_PORT"
ok "Secrets ready in .env"

# ---------------------------------------------------------------- fetch ---
info "Cloning DFIR-IRIS v$IRIS_VERSION into $IRIS_DIR"
mkdir -p "$STACK_DIR"
git clone --quiet --depth 1 -b "v$IRIS_VERSION" https://github.com/dfir-iris/iris-web.git "$IRIS_DIR" \
  || die "Could not clone iris-web tag v$IRIS_VERSION. Check IRIS_VERSION in .env."
cd "$IRIS_DIR"

# --------------------------------------------------------------- config ---
cp .env.model .env && chmod 600 .env
sed -i \
  -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$IRIS_DB_PASSWORD|" \
  -e "s|^POSTGRES_ADMIN_PASSWORD=.*|POSTGRES_ADMIN_PASSWORD=$IRIS_DB_ADMIN_PASSWORD|" \
  -e "s|^IRIS_SECRET_KEY=.*|IRIS_SECRET_KEY=$IRIS_SECRET_KEY|" \
  -e "s|^IRIS_SECURITY_PASSWORD_SALT=.*|IRIS_SECURITY_PASSWORD_SALT=$IRIS_PASSWORD_SALT|" \
  -e "s|^#\?IRIS_ADM_PASSWORD=.*|IRIS_ADM_PASSWORD=$IRIS_ADMIN_PASSWORD|" \
  -e "s|^#\?IRIS_ADM_API_KEY=.*|IRIS_ADM_API_KEY=$IRIS_ADMIN_API_KEY|" \
  -e "s|^INTERFACE_HTTPS_PORT=.*|INTERFACE_HTTPS_PORT=$IRIS_PORT|" \
  -e "s|^SERVER_NAME=.*|SERVER_NAME=$HOST_IP|" \
  -e "s|^KEY_FILENAME=.*|KEY_FILENAME=nullroute_iris_key.pem|" \
  -e "s|^CERT_FILENAME=.*|CERT_FILENAME=nullroute_iris_cert.pem|" \
  .env
for expected in "IRIS_ADM_API_KEY=$IRIS_ADMIN_API_KEY" "INTERFACE_HTTPS_PORT=$IRIS_PORT" "KEY_FILENAME=nullroute_iris_key.pem"; do
  grep -qxF "$expected" .env || die "Could not apply '${expected%%=*}' to the IRIS .env (unexpected format)"
done
if grep -qE "MUST_BE_CHANGED|NotThisOne" .env; then
  die "A placeholder secret is still present in the IRIS .env"
fi
ok "IRIS configured: generated secrets, HTTPS on $IRIS_PORT"

# ----------------------------------------------------------------- TLS ---
info "Replacing the demo TLS certificate"
CERT_DIR="certificates/web_certificates"
rm -f "$CERT_DIR"/iris_dev_cert.pem "$CERT_DIR"/iris_dev_key.pem
openssl req -x509 -newkey rsa:4096 -sha256 -days 825 -nodes \
  -keyout "$CERT_DIR/nullroute_iris_key.pem" -out "$CERT_DIR/nullroute_iris_cert.pem" \
  -subj "/CN=$HOST_IP" -addext "subjectAltName=IP:$HOST_IP" 2>/dev/null
chmod 644 "$CERT_DIR"/nullroute_iris_*.pem
ok "Certificate generated for $HOST_IP (demo key pair removed)"

# ---------------------------------------------------------------- start ---
info "Starting DFIR-IRIS (the first run pulls ~1.5GB of images)"
docker compose up -d

info "Waiting for the IRIS API"
for i in $(seq 1 60); do
  code="$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $IRIS_ADMIN_API_KEY" "$BASE/api/ping" || true)"
  [[ "$code" == "200" ]] && break
  sleep 5
  (( i == 60 )) && die "IRIS API not ready after 5 minutes (last HTTP $code). Check: docker compose logs app"
done
ok "IRIS API up; admin API key accepted"

# ------------------------------------------------------ service account ---
info "Creating the nullroute-soar service account"
users="$(iris_api GET /manage/users/list)"
soar_id="$(python3 -c 'import sys,json
for u in json.load(sys.stdin).get("data") or []:
    if u.get("user_login") == "nullroute-soar": print(u.get("user_id"))' <<<"$users")"

if [[ -z "$soar_id" ]]; then
  body="$(python3 -c 'import json,sys; print(json.dumps({"user_name":"Nullroute SOAR","user_login":"nullroute-soar",
    "user_email":"soar@nullroute.local","user_password":sys.argv[1],"user_isadmin":False,"user_is_service_account":True}))' "$IRIS_SOAR_PASSWORD")"
  resp="$(iris_api POST /manage/users/add "$body")"
  [[ "$(json_get status <<<"$resp")" == "success" ]] || die "Could not create the service account: $resp"
  soar_id="$(json_get data.id <<<"$resp")"
  [[ -n "$soar_id" ]] || soar_id="$(json_get data.user_id <<<"$resp")"
  IRIS_SOAR_API_KEY="$(json_get data.user_api_key <<<"$resp")"
  if [[ -z "$soar_id" ]]; then
    soar_id="$(iris_api GET /manage/users/list | python3 -c 'import sys,json
for u in json.load(sys.stdin).get("data") or []:
    if u.get("user_login") == "nullroute-soar": print(u.get("user_id"))')"
  fi
else
  warn "nullroute-soar already exists (id $soar_id); renewing its API key"
  resp="$(iris_api POST "/manage/users/renew-api-key/$soar_id")"
  IRIS_SOAR_API_KEY="$(json_get data.user_api_key <<<"$resp")"
fi
[[ -n "$soar_id" && -n "$IRIS_SOAR_API_KEY" ]] || die "Service account created but no ID or API key returned"

groups="$(iris_api GET /manage/groups/list)"
analysts_id="$(python3 -c 'import sys,json
for g in json.load(sys.stdin).get("data") or []:
    if g.get("group_name") == "Analysts": print(g.get("group_id"))' <<<"$groups")"
[[ -n "$analysts_id" ]] || die "IRIS group 'Analysts' not found"
resp="$(iris_api POST "/manage/users/$soar_id/groups/update" "{\"groups_membership\": [$analysts_id]}")"
[[ "$(json_get status <<<"$resp")" == "success" ]] || die "Could not add nullroute-soar to Analysts: $resp"

customers="$(iris_api GET /manage/customers/list)"
customer_id="$(python3 -c 'import sys,json
d=json.load(sys.stdin).get("data") or []
print(d[0].get("customer_id") if d else "")' <<<"$customers")"
[[ -n "$customer_id" ]] || die "No IRIS customer found"
resp="$(iris_api POST "/manage/users/$soar_id/customers/update" "{\"customers_membership\": [$customer_id]}")"
[[ "$(json_get status <<<"$resp")" == "success" ]] || die "Could not grant nullroute-soar access to customer $customer_id: $resp"
[[ "$customer_id" == "1" ]] || warn "Default customer has id $customer_id (expected 1); update IRIS_CUSTOMER_ID in the integration"

set_env IRIS_SOAR_API_KEY "$IRIS_SOAR_API_KEY"
set_env IRIS_CUSTOMER_ID "$customer_id"
code="$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $IRIS_SOAR_API_KEY" "$BASE/api/ping")"
[[ "$code" == "200" ]] || die "The service account's API key was rejected (HTTP $code)"
ok "nullroute-soar ready: Analysts group, customer $customer_id, key saved as IRIS_SOAR_API_KEY"

# -------------------------------------------------------------- summary ---
cat <<EOF

$(printf '\033[1;32m')DFIR-IRIS is up and hardened.$(printf '\033[0m')

  URL       : https://$HOST_IP:$IRIS_PORT   (user: administrator, password: IRIS_ADMIN_PASSWORD in .env)
  Stack dir : $IRIS_DIR   (outside the repo, never committed)
  SOAR user : nullroute-soar (service account, API only)

Next: ./deploy/shuffle.sh, then ./deploy/soar-link.sh

EOF
