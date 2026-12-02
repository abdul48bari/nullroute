#!/usr/bin/env bash
# Nullroute - harden the SOC server host (run once, after deploy/wazuh.sh)
#   - automatic security updates
#   - host firewall: SSH only from the admin subnet
#   - SSH: no root login, limited auth attempts; optionally keys-only
#
# Usage:
#   sudo ./deploy/harden-host.sh                    updates + firewall + basic SSH hardening
#   sudo ./deploy/harden-host.sh --ssh-keys-only    also disable SSH password logins
#                                                   (add your SSH public key FIRST)
#
# Note: ports published by Docker (443, 1514, 1515, 514/udp) bypass ufw by design.
# That's why deploy/wazuh.sh binds the internal ports (9200, 55000) to localhost.

set -euo pipefail

info() { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

[[ "$(id -u)" -eq 0 ]] || die "Run this script with sudo"
KEYS_ONLY=false
[[ "${1:-}" == "--ssh-keys-only" ]] && KEYS_ONLY=true
ADMIN_USER="${SUDO_USER:-}"

# Admin subnet: NULLROUTE_ADMIN_CIDR, or the subnet of this host's primary interface.
if [[ -n "${NULLROUTE_ADMIN_CIDR:-}" ]]; then
  ADMIN_CIDR="$NULLROUTE_ADMIN_CIDR"
else
  iface_cidr="$(ip -o -f inet addr show scope global | awk '{print $4}' | head -1)"
  ADMIN_CIDR="$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_interface(sys.argv[1]).network)' "$iface_cidr")"
fi

# -------------------------------------------------- automatic updates ---
info "Enabling automatic security updates"
export DEBIAN_FRONTEND=noninteractive
# Wait (up to 10 min) if another apt process, e.g. unattended-upgrades, holds the lock.
APT=(apt-get -o DPkg::Lock::Timeout=600)
"${APT[@]}" update -qq
"${APT[@]}" install -y -qq unattended-upgrades ufw >/dev/null
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
systemctl enable --now unattended-upgrades >/dev/null 2>&1
ok "Automatic security updates enabled"

# ------------------------------------------------------------ firewall ---
info "Configuring ufw (SSH allowed only from $ADMIN_CIDR)"
ufw --force reset >/dev/null
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow from "$ADMIN_CIDR" to any port 22 proto tcp comment "Nullroute admin SSH" >/dev/null
ufw --force enable >/dev/null
ok "Firewall enabled: inbound denied except SSH from $ADMIN_CIDR (+ Docker-published service ports)"

# ----------------------------------------------------------------- ssh ---
DROPIN="/etc/ssh/sshd_config.d/10-nullroute.conf"
{
  echo "# Nullroute SSH hardening"
  echo "PermitRootLogin no"
  echo "MaxAuthTries 3"
  echo "X11Forwarding no"
} > "$DROPIN"

if $KEYS_ONLY; then
  [[ -n "$ADMIN_USER" ]] || die "Run with sudo from your normal user so the script can check your SSH keys"
  auth_keys="$(getent passwd "$ADMIN_USER" | cut -d: -f6)/.ssh/authorized_keys"
  [[ -s "$auth_keys" ]] || die "No SSH public key in $auth_keys. Add your key first, or you will be locked out."
  {
    echo "PasswordAuthentication no"
    echo "KbdInteractiveAuthentication no"
  } >> "$DROPIN"
fi

sshd -t || { rm -f "$DROPIN"; die "SSH config test failed; change reverted"; }
systemctl reload ssh
if $KEYS_ONLY; then
  ok "SSH hardened: keys only, no root login, 3 attempts max"
  warn "Keep this session open and test a NEW ssh login before closing it."
else
  ok "SSH hardened: no root login, 3 attempts max (passwords still allowed; use --ssh-keys-only to disable)"
fi
