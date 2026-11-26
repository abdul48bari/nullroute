#!/usr/bin/env bash
# Nullroute - enroll a Debian/Ubuntu endpoint
# Installs the Wazuh agent (pinned to the manager's version) and auditd with
# command-execution logging, then connects the agent to the Nullroute server.
#
# Usage: sudo ./enroll-linux.sh <manager-ip> [agent-name]
#   Optional: WAZUH_VERSION=4.14.11 sudo -E ./enroll-linux.sh ...

set -euo pipefail

info() { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

MANAGER="${1:-}"
AGENT_NAME="${2:-$(hostname)}"
VERSION="${WAZUH_VERSION:-4.14.11}"
OSSEC_CONF="/var/ossec/etc/ossec.conf"

[[ -n "$MANAGER" ]] || die "Usage: sudo $0 <manager-ip> [agent-name]"
[[ "$(id -u)" -eq 0 ]] || die "Run this script with sudo"
source /etc/os-release
[[ "$ID" == "ubuntu" || "$ID" == "debian" || "${ID_LIKE:-}" == *debian* ]] \
  || die "This script supports Debian/Ubuntu only (detected: $ID)"

# ------------------------------------------------------- prerequisites ---
info "Installing prerequisites (curl, gnupg, auditd, netcat)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl gnupg auditd netcat-openbsd >/dev/null
ok "Prerequisites installed"

info "Checking connectivity to $MANAGER"
for port in 1514 1515; do
  nc -z -w 5 "$MANAGER" "$port" || die "Cannot reach $MANAGER:$port. Check the VM network and that Wazuh is running."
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

# -------------------------------------------------------------- agent ---
if dpkg -s wazuh-agent >/dev/null 2>&1; then
  warn "wazuh-agent is already installed ($(dpkg-query -W -f='${Version}' wazuh-agent)); skipping install"
else
  info "Installing wazuh-agent ${VERSION}-1 as '$AGENT_NAME'"
  WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="$AGENT_NAME" \
    apt-get install -y -qq "wazuh-agent=${VERSION}-1" >/dev/null
  ok "wazuh-agent installed"
fi
# Never let apt upgrade the agent past the manager's version.
apt-mark hold wazuh-agent >/dev/null

# ------------------------------------------------------------- auditd ---
info "Configuring auditd to log every executed command"
cat > /etc/audit/rules.d/nullroute.rules <<'EOF'
# Nullroute: log every command execution. The key is recognised by Wazuh's built-in rules.
-a exit,always -F arch=b64 -S execve -k audit-wazuh-c
-a exit,always -F arch=b32 -S execve -k audit-wazuh-c
EOF
augenrules --load >/dev/null
rules="$(auditctl -l)"
[[ "$rules" == *"audit-wazuh-c"* ]] || die "auditd rules did not load"
ok "auditd rules loaded"

if ! grep -q "/var/log/audit/audit.log" "$OSSEC_CONF"; then
  cat >> "$OSSEC_CONF" <<'EOF'

<ossec_config>
  <localfile>
    <log_format>audit</log_format>
    <location>/var/log/audit/audit.log</location>
  </localfile>
</ossec_config>
EOF
  ok "Agent configured to read the audit log"
fi

# -------------------------------------------------------------- start ---
info "Starting the agent"
systemctl daemon-reload
systemctl enable wazuh-agent >/dev/null 2>&1
systemctl restart wazuh-agent

for i in $(seq 1 12); do
  grep -q "Connected to the server" /var/ossec/logs/ossec.log 2>/dev/null && break
  sleep 5
  (( i == 12 )) && die "Agent did not connect within 60s. Check: tail -20 /var/ossec/logs/ossec.log"
done
ok "Agent '$AGENT_NAME' connected to $MANAGER. It should now show as Active in the dashboard."
