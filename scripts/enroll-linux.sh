#!/usr/bin/env bash
# Nullroute - enroll a Debian/Ubuntu endpoint
# Installs auditd (command-execution logging) and the Wazuh agent pinned to the
# manager's version, enrolls it with the enrollment password into the "linux"
# agent group, whose log collection is managed centrally from the SOC server.
#
# Usage:
#   sudo ./enroll-linux.sh <manager-ip> [agent-name] [--reinstall]
#
#   The enrollment password (WAZUH_ENROLLMENT_PASSWORD in the server's .env) is
#   prompted for, or read from NULLROUTE_ENROLL_PASSWORD for unattended rollout:
#     sudo NULLROUTE_ENROLL_PASSWORD='...' ./enroll-linux.sh 10.0.0.5 web01
#   --reinstall removes an existing agent first (use when the server was rebuilt).

set -euo pipefail

info() { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

REINSTALL=false
ARGS=()
for a in "$@"; do
  if [[ "$a" == "--reinstall" ]]; then REINSTALL=true; else ARGS+=("$a"); fi
done
MANAGER="${ARGS[0]:-}"
AGENT_NAME="${ARGS[1]:-$(hostname)}"
VERSION="${WAZUH_VERSION:-4.14.11}"
GROUP="${NULLROUTE_AGENT_GROUP:-linux}"

[[ -n "$MANAGER" ]] || die "Usage: sudo $0 <manager-ip> [agent-name] [--reinstall]"
[[ "$(id -u)" -eq 0 ]] || die "Run this script with sudo"
source /etc/os-release
[[ "$ID" == "ubuntu" || "$ID" == "debian" || "${ID_LIKE:-}" == *debian* ]] \
  || die "This script supports Debian/Ubuntu only (detected: $ID)"

ENROLL_PW="${NULLROUTE_ENROLL_PASSWORD:-}"
if [[ -z "$ENROLL_PW" ]]; then
  read -rsp "Enrollment password (WAZUH_ENROLLMENT_PASSWORD from the server's .env): " ENROLL_PW; echo
fi
[[ -n "$ENROLL_PW" ]] || die "An enrollment password is required"

# ------------------------------------------------------- prerequisites ---
info "Installing prerequisites (curl, gnupg, auditd, netcat)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl gnupg auditd netcat-openbsd >/dev/null
ok "Prerequisites installed"

info "Checking connectivity to $MANAGER"
for port in 1514 1515; do
  nc -z -w 5 "$MANAGER" "$port" || die "Cannot reach $MANAGER:$port. Check the network and that Wazuh is running."
done
ok "Manager reachable on 1514 and 1515"

# --------------------------------------------------------- wazuh repo ---
# Modern keyring format: Ubuntu 26.04's apt rejects the legacy gnupg-ring import.
info "Adding the Wazuh package repository"
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor --yes -o /usr/share/keyrings/wazuh.gpg
chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
  > /etc/apt/sources.list.d/wazuh.list
apt-get update -qq
policy="$(apt-cache policy wazuh-agent)"
[[ "$policy" == *"${VERSION}-1"* ]] || die "wazuh-agent ${VERSION}-1 not found in the Wazuh repository"
ok "Repository added and verified"

# ------------------------------------------------------------- remove ---
if dpkg -s wazuh-agent >/dev/null 2>&1; then
  if $REINSTALL; then
    info "--reinstall: removing the existing agent and its old keys"
    systemctl stop wazuh-agent 2>/dev/null || true
    apt-mark unhold wazuh-agent >/dev/null
    apt-get purge -y -qq wazuh-agent >/dev/null
    rm -rf /var/ossec
    ok "Old agent removed"
  else
    die "wazuh-agent is already installed. Re-run with --reinstall to replace it (e.g. after a server rebuild)."
  fi
fi

# -------------------------------------------------------------- agent ---
info "Installing wazuh-agent ${VERSION}-1 as '$AGENT_NAME' (group: $GROUP)"
WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="$AGENT_NAME" WAZUH_AGENT_GROUP="$GROUP" \
WAZUH_REGISTRATION_PASSWORD="$ENROLL_PW" \
  apt-get install -y -qq "wazuh-agent=${VERSION}-1" >/dev/null
# Never let apt upgrade the agent past the manager's version.
apt-mark hold wazuh-agent >/dev/null
ok "wazuh-agent installed"

# ------------------------------------------------------------- auditd ---
info "Configuring auditd to log every executed command"
rm -f /etc/audit/rules.d/wazuh.rules   # legacy name from manual setups; avoids duplicate rules
cat > /etc/audit/rules.d/nullroute.rules <<'EOF'
# Nullroute: log every command execution. The key is recognised by Wazuh's built-in rules.
-a exit,always -F arch=b64 -S execve -k audit-wazuh-c
-a exit,always -F arch=b32 -S execve -k audit-wazuh-c
EOF
augenrules --load >/dev/null
rules="$(auditctl -l)"
[[ "$rules" == *"audit-wazuh-c"* ]] || die "auditd rules did not load"
ok "auditd rules loaded (the audit log itself is collected via the central 'linux' group config)"

# -------------------------------------------------------------- start ---
info "Starting the agent"
systemctl daemon-reload
systemctl enable wazuh-agent >/dev/null 2>&1
systemctl restart wazuh-agent

for i in $(seq 1 12); do
  if grep -q "Connected to the server" /var/ossec/logs/ossec.log 2>/dev/null; then break; fi
  if grep -qi "Invalid password" /var/ossec/logs/ossec.log 2>/dev/null; then
    die "The manager rejected the enrollment password. Check WAZUH_ENROLLMENT_PASSWORD in the server's .env."
  fi
  sleep 5
  (( i == 12 )) && die "Agent did not connect within 60s. Check: tail -20 /var/ossec/logs/ossec.log"
done
ok "Agent '$AGENT_NAME' enrolled and connected to $MANAGER. It should now show as Active in the dashboard."
