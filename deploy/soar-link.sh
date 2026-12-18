#!/usr/bin/env bash
# Nullroute - Phase 2: connect Wazuh -> Shuffle -> DFIR-IRIS -> Discord
#   - imports workflows/wazuh-alert-intake.json into Shuffle with its variables filled in
#   - starts the webhook with a required auth header (requests without it get HTTP 401)
#   - joins the Wazuh manager to Shuffle's Docker network through a compose override,
#     so the link survives restarts and container recreation
#   - installs the custom-nullroute-shuffle integration (auth header, severity mapping,
#     JSON built safely in Python) and verifies it in the manager's LIVE config
#   - finishes with a self-test: a synthetic alert must come out as an IRIS alert
#
# Run after deploy/wazuh.sh, deploy/iris.sh and deploy/shuffle.sh. Safe to re-run:
# an existing "Nullroute - Wazuh alert intake" workflow and its webhook are replaced.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ENV_FILE="$REPO_ROOT/.env"
WORKFLOW_FILE="$REPO_ROOT/workflows/wazuh-alert-intake.json"
INTEGRATION_FILE="$REPO_ROOT/integrations/custom-nullroute-shuffle.py"

info() { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

[[ -f "$ENV_FILE" ]] || die ".env not found. Run the deploy scripts in order first."
for var in DISCORD_WEBHOOK_URL SHUFFLE_HOOK_TOKEN SHUFFLE_WAZUH_WEBHOOK_ID WAZUH_ALERT_LEVEL; do
  grep -q "^$var=" "$ENV_FILE" || echo "$var=" >> "$ENV_FILE"
done
set -a
# shellcheck source=/dev/null
source "$ENV_FILE"
set +a

STACK_DIR="${NULLROUTE_STACK_DIR:-$HOME/nullroute-stack}"
WAZUH_DIR="$STACK_DIR/wazuh-docker/single-node"
HOST_IP="${NULLROUTE_HOST_IP:-$(hostname -I | awk '{print $1}')}"
IRIS_PORT="${IRIS_PORT:-8443}"
ALERT_LEVEL="${WAZUH_ALERT_LEVEL:-10}"
SHUFFLE="http://127.0.0.1:5001"
WF_NAME="Nullroute - Wazuh alert intake"

gen_token() {
  local p
  p="$(openssl rand -base64 48)"; p="${p//[^A-Za-z0-9]/}"; printf '%s' "${p:0:40}"
}
set_env() { sed -i "s|^$1=.*|$1=$2|" "$ENV_FILE"; }
json_get() { python3 -c 'import sys,json
d=json.load(sys.stdin)
for k in sys.argv[1].split("."):
    d = d[int(k)] if isinstance(d, list) else (d or {}).get(k)
print("" if d is None else d)' "$1"; }
shuffle_api() {  # shuffle_api METHOD PATH [curl args...]
  local method="$1" path="$2"; shift 2
  curl -s -X "$method" "$SHUFFLE$path" -H "Authorization: Bearer $SHUFFLE_API_KEY" "$@"
}

# ------------------------------------------------------------- preflight ---
info "Preflight checks"
[[ -n "${SHUFFLE_API_KEY:-}" ]]   || die "SHUFFLE_API_KEY missing in .env. Run ./deploy/shuffle.sh first."
[[ -n "${IRIS_SOAR_API_KEY:-}" ]] || die "IRIS_SOAR_API_KEY missing in .env. Run ./deploy/iris.sh first."
[[ -d "$WAZUH_DIR" ]]             || die "Wazuh stack not found at $WAZUH_DIR. Run ./deploy/wazuh.sh first."
[[ -f "$WORKFLOW_FILE" && -f "$INTEGRATION_FILE" ]] || die "Run this from a complete copy of the repo."
[[ "$ALERT_LEVEL" =~ ^[0-9]+$ ]]  || die "WAZUH_ALERT_LEVEL must be a number"
code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $SHUFFLE_API_KEY" "$SHUFFLE/api/v1/workflows")"
[[ "$code" == "200" ]] || die "Shuffle API not reachable with SHUFFLE_API_KEY (HTTP $code)"
code="$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $IRIS_SOAR_API_KEY" "https://127.0.0.1:$IRIS_PORT/api/ping")"
[[ "$code" == "200" ]] || die "IRIS not reachable with IRIS_SOAR_API_KEY (HTTP $code)"
ok "Shuffle and IRIS reachable with their keys"

# --------------------------------------------------------------- Discord ---
if [[ -z "${DISCORD_WEBHOOK_URL:-}" ]]; then
  read -rsp "Discord webhook URL (Enter to skip Discord notifications): " DISCORD_WEBHOOK_URL; echo
fi
if [[ -n "$DISCORD_WEBHOOK_URL" ]]; then
  [[ "$DISCORD_WEBHOOK_URL" =~ ^https://(discord\.com|discordapp\.com)/api/webhooks/[0-9]+/[A-Za-z0-9_-]+$ ]] \
    || die "That doesn't look like a Discord webhook URL"
  set_env DISCORD_WEBHOOK_URL "$DISCORD_WEBHOOK_URL"
  ok "Discord notifications enabled (URL saved in .env)"
else
  warn "No Discord webhook: the notify_discord step is left out of the workflow"
fi

[[ -n "${SHUFFLE_HOOK_TOKEN:-}" ]] || { SHUFFLE_HOOK_TOKEN="$(gen_token)"; set_env SHUFFLE_HOOK_TOKEN "$SHUFFLE_HOOK_TOKEN"; }

# ------------------------------------------------------ Shuffle workflow ---
info "Importing the workflow into Shuffle"
ORG_ID="$(shuffle_api GET /api/v1/getinfo | json_get active_org.id)"
[[ -n "$ORG_ID" ]] || die "Could not read the Shuffle organisation ID"

existing="$(shuffle_api GET /api/v1/workflows | python3 -c 'import sys,json
for w in json.load(sys.stdin) or []:
    if w.get("name") == sys.argv[1]:
        print(w.get("id"), " ".join(t.get("id","") for t in (w.get("triggers") or [])))' "$WF_NAME")"
if [[ -n "$existing" ]]; then
  read -r old_wf old_triggers <<<"$existing"
  warn "Replacing the existing workflow $old_wf"
  for t in $old_triggers; do shuffle_api DELETE "/api/v1/hooks/$t/delete" -H "Org-Id: $ORG_ID" >/dev/null || true; done
  shuffle_api DELETE "/api/v1/workflows/$old_wf" -H "Org-Id: $ORG_ID" >/dev/null || true
fi

resp="$(shuffle_api POST /api/v1/workflows -H "Content-Type: application/json" -H "Org-Id: $ORG_ID" \
  -d "$(python3 -c 'import json,sys; print(json.dumps({"name":sys.argv[1],"description":"Nullroute alert intake",
       "tags":[],"default_return_value":"","blogpost":"","status":"production"}))' "$WF_NAME")")"
WF_ID="$(json_get id <<<"$resp")"
[[ -n "$WF_ID" ]] || die "Could not create the workflow: $resp"

TRIGGER_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
WEBHOOK_ID="webhook_$TRIGGER_ID"
WF_JSON="$(mktemp)"; trap 'rm -f "$WF_JSON"' EXIT
python3 - "$WORKFLOW_FILE" "$WF_JSON" "$WF_ID" "$ORG_ID" "$TRIGGER_ID" \
  "https://$HOST_IP:3443/api/v1/hooks/$WEBHOOK_ID" "X-Nullroute-Token: $SHUFFLE_HOOK_TOKEN" \
  "https://$HOST_IP:$IRIS_PORT/alerts/add" "$IRIS_SOAR_API_KEY" "$DISCORD_WEBHOOK_URL" <<'EOF'
import json, sys
src, dst, wf_id, org_id, trig_id, hook_url, auth, iris_url, iris_key, discord = sys.argv[1:11]
text = open(src).read()
text = text.replace("__TRIGGER_ID__", trig_id)
wf = json.loads(text)
for p in wf["triggers"][0]["parameters"]:
    if p["name"] == "url": p["value"] = hook_url
    if p["name"] == "auth_headers": p["value"] = auth
values = {"iris_url": iris_url, "iris_api_key": iris_key, "discord_webhook": discord}
for v in wf["workflow_variables"]:
    v["value"] = values.get(v["name"], "")
if not discord:
    drop = {a["id"] for a in wf["actions"] if a["label"] == "notify_discord"}
    wf["actions"] = [a for a in wf["actions"] if a["id"] not in drop]
    wf["branches"] = [b for b in wf["branches"] if b["destination_id"] not in drop]
    wf["workflow_variables"] = [v for v in wf["workflow_variables"] if v["name"] != "discord_webhook"]
wf.update({"id": wf_id, "org_id": org_id, "owner": "", "org": [], "execution_org": {},
           "previously_saved": False, "first_save": False})
json.dump(wf, open(dst, "w"))
EOF
resp="$(shuffle_api PUT "/api/v1/workflows/$WF_ID?skip_save=true" -H "Content-Type: application/json" \
  -H "Org-Id: $ORG_ID" --data-binary "@$WF_JSON")"
[[ "$(json_get success <<<"$resp")" == "True" ]] || die "Could not save the workflow: $resp"
START_NODE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["start"])' "$WF_JSON")"
ok "Workflow imported ($WF_ID)"

info "Starting the webhook with a required auth header"
hook_body="$(python3 -c 'import json,sys; print(json.dumps({"name":"wazuh_alerts","type":"webhook","id":sys.argv[1],
  "workflow":sys.argv[2],"start":sys.argv[3],"environment":"onprem","auth":sys.argv[4],
  "custom_response":"","version":"v1","version_timeout":15}))' \
  "$TRIGGER_ID" "$WF_ID" "$START_NODE" "X-Nullroute-Token: $SHUFFLE_HOOK_TOKEN")"
resp="$(shuffle_api POST /api/v1/hooks/new -H "Content-Type: application/json" -H "Org-Id: $ORG_ID" -d "$hook_body")"
[[ "$(json_get success <<<"$resp")" == "True" ]] || die "Could not start the webhook: $resp"

for url in "$SHUFFLE/api/v1/hooks/$WEBHOOK_ID" "https://127.0.0.1:3443/api/v1/hooks/$WEBHOOK_ID"; do
  code="$(curl -sk -o /dev/null -w '%{http_code}' -X POST "$url" -H "Content-Type: application/json" -d '{"probe":true}')"
  [[ "$code" == "401" ]] || die "Webhook accepted a request WITHOUT the token at $url (HTTP $code)"
  code="$(curl -sk -o /dev/null -w '%{http_code}' -X POST "$url" -H "X-Nullroute-Token: wrong" -d '{"probe":true}')"
  [[ "$code" == "401" ]] || die "Webhook accepted a WRONG token at $url (HTTP $code)"
done
set_env SHUFFLE_WAZUH_WEBHOOK_ID "$WEBHOOK_ID"
ok "Webhook running; requests without the right token are rejected (401), including from the LAN"

# ---------------------------------------------------- Wazuh <-> Shuffle ---
info "Joining the Wazuh manager to Shuffle's network (compose override)"
cd "$WAZUH_DIR"
cat > docker-compose.override.yml <<'EOF'
# Nullroute: lets the Wazuh manager reach Shuffle's backend on a private
# Docker network instead of the LAN. Written by deploy/soar-link.sh.
services:
  wazuh.manager:
    networks:
      - default
      - shuffle
networks:
  shuffle:
    external: true
    name: shuffle_shuffle
EOF

MGR_CFG="config/wazuh_cluster/wazuh_manager.conf"
python3 - "$MGR_CFG" "http://shuffle-backend:5001/api/v1/hooks/$WEBHOOK_ID" "$SHUFFLE_HOOK_TOKEN" "$ALERT_LEVEL" <<'EOF'
import re, sys
path, hook, token, level = sys.argv[1:5]
conf = open(path).read()
conf = re.sub(r"\s*<integration>\s*<name>(shuffle|custom-nullroute-shuffle)</name>.*?</integration>", "", conf, flags=re.S)
block = f"""
  <integration>
    <name>custom-nullroute-shuffle</name>
    <hook_url>{hook}</hook_url>
    <api_key>{token}</api_key>
    <level>{level}</level>
    <alert_format>json</alert_format>
  </integration>
"""
i = conf.rfind("</ossec_config>")
open(path, "w").write(conf[:i] + block + conf[i:])
EOF
[[ "$(grep -c "<name>custom-nullroute-shuffle</name>" "$MGR_CFG")" == "1" ]] || die "Could not write the integration block"

docker compose up -d wazuh.manager >/dev/null
MGR="$(docker compose ps -q wazuh.manager)"
for i in $(seq 1 36); do
  st="$(docker exec "$MGR" /var/ossec/bin/wazuh-control status 2>/dev/null || true)"
  [[ "$st" == *"wazuh-analysisd is running"* ]] && break
  sleep 5
  (( i == 36 )) && die "Wazuh manager did not come back after joining the network"
done
nets="$(docker inspect "$MGR" --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}')"
[[ "$nets" == *shuffle_shuffle* ]] || die "Manager is not on shuffle_shuffle (networks: $nets)"
ok "Manager on Shuffle's network (declared in compose, survives recreation)"

info "Installing the custom-nullroute-shuffle integration"
docker cp "$INTEGRATION_FILE" "$MGR:/var/ossec/integrations/custom-nullroute-shuffle.py"
docker exec "$MGR" bash -c '
  set -e
  cd /var/ossec/integrations
  cp shuffle custom-nullroute-shuffle
  chown root:wazuh custom-nullroute-shuffle custom-nullroute-shuffle.py
  chmod 750 custom-nullroute-shuffle custom-nullroute-shuffle.py
  cp /wazuh-config-mount/etc/ossec.conf /var/ossec/etc/ossec.conf
  chown root:wazuh /var/ossec/etc/ossec.conf && chmod 660 /var/ossec/etc/ossec.conf
  /var/ossec/bin/wazuh-control restart >/dev/null 2>&1'
sleep 20

live="$(docker exec "$MGR" grep -c "<name>custom-nullroute-shuffle</name>" /var/ossec/etc/ossec.conf || true)"
[[ "$live" == "1" ]] || die "Integration missing from the manager's LIVE config"
st="$(docker exec "$MGR" /var/ossec/bin/wazuh-control status 2>/dev/null || true)"
[[ "$st" == *"wazuh-integratord is running"* ]] \
  || die "wazuh-integratord is not running. Check: docker exec $MGR tail -20 /var/ossec/logs/ossec.log"
docker exec "$MGR" grep -q "Enabling integration for: 'custom-nullroute-shuffle'" /var/ossec/logs/ossec.log \
  || die "integratord did not enable custom-nullroute-shuffle"
ok "Integration enabled in the live config (level >= $ALERT_LEVEL)"

# ------------------------------------------------------------ self-test ---
info "Self-test: sending a synthetic alert through the whole pipeline"
TEST_REF="nullroute-selftest-$(date +%s)"
docker exec -i "$MGR" bash -c "cat > /tmp/$TEST_REF.json" <<EOF
{"timestamp":"$(date -u +%Y-%m-%dT%H:%M:%S.000+0000)","id":"$TEST_REF",
 "rule":{"id":"100199","level":$ALERT_LEVEL,"description":"Nullroute self-test: \"SOAR pipeline\" check","mitre":{"id":["T1562.001"]}},
 "agent":{"id":"000","name":"soc-server"},"manager":{"name":"nullroute"},"full_log":"Nullroute pipeline self-test"}
EOF
docker exec "$MGR" bash -c "/var/ossec/integrations/custom-nullroute-shuffle /tmp/$TEST_REF.json '$SHUFFLE_HOOK_TOKEN' 'http://shuffle-backend:5001/api/v1/hooks/$WEBHOOK_ID'; rc=\$?; rm -f /tmp/$TEST_REF.json; exit \$rc" \
  || die "The integration could not deliver the test alert. Check: docker exec $MGR tail -5 /var/ossec/logs/integrations.log"

found=0
for i in $(seq 1 24); do
  sleep 5
  total="$(curl -sk -H "Authorization: Bearer $IRIS_SOAR_API_KEY" \
    "https://127.0.0.1:$IRIS_PORT/alerts/filter?source_reference=$TEST_REF" | python3 -c 'import sys,json
d=json.load(sys.stdin).get("data") or {}
print(d.get("total") or len(d.get("alerts") or []))' 2>/dev/null || echo 0)"
  if [[ "${total:-0}" != "0" ]]; then found=1; break; fi
done
(( found == 1 )) || die "Test alert did not reach IRIS within 2 minutes. Check the latest run in Shuffle."
ok "Self-test passed: synthetic alert (title with quotes) became an IRIS alert"
[[ -n "$DISCORD_WEBHOOK_URL" ]] && ok "Check Discord: a 'Nullroute self-test' card should have arrived"

cat <<EOF

$(printf '\033[1;32m')Wazuh -> Shuffle -> IRIS$( [[ -n "$DISCORD_WEBHOOK_URL" ]] && printf ' -> Discord') is linked and verified.$(printf '\033[0m')

  Alerts at level >= $ALERT_LEVEL are forwarded by the custom-nullroute-shuffle integration.
  Webhook: token-protected (SHUFFLE_HOOK_TOKEN in .env); the workflow lives in Shuffle as "$WF_NAME".

  Real test: on a Linux endpoint run
    sudo systemctl stop wazuh-agent; sleep 20; sudo systemctl start wazuh-agent
  and watch IRIS -> Alerts.

EOF
