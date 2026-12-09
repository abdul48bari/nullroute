# Nullroute

An open-source SOC stack built from Wazuh (SIEM), Shuffle (SOAR) and DFIR-IRIS (case management), hardened by default and deployed with scripts instead of manual setup.

The goal: a security operations pipeline that a student, homelab or small team can stand up quickly, that detects and triages alerts with minimal human effort, and that proves its own detection coverage. Planned next: a local LLM that triages every alert (no data leaves the server) and automated attack simulation that measures what the system actually catches.

> **Status: work in progress.**
> Phase 1 (detection) is automated and tested from a clean install.
> Phase 2 (SOAR + case management) works end to end; its automation is in progress.

## What works today

```
Endpoint event (e.g. an attacker stops the security agent)
  → Wazuh detects it (custom tamper rule, MITRE T1562.001)
  → Shuffle receives the alert over a private Docker network
  → DFIR-IRIS opens an alert with the full evidence attached
  → Discord gets a short summary with the IRIS alert number
```

No manual step between the event on the endpoint and the notification.

## Architecture

```mermaid
flowchart LR
  subgraph Endpoints
    W[Windows<br/>Sysmon + Wazuh agent]
    L[Linux<br/>auditd + Wazuh agent]
  end
  subgraph SOC server
    WM[Wazuh manager<br/>rules + agent groups]
    WI[(Wazuh indexer)]
    WD[Wazuh dashboard]
    S[Shuffle SOAR]
    I[DFIR-IRIS]
  end
  D[Discord]

  W -- 1514/1515 --> WM
  L -- 1514/1515 --> WM
  WM --> WI --> WD
  WM -- private network --> S
  S -- service account API --> I
  S -- summary only --> D
```

## Security design

Every component ships with defaults that are unsafe to run as-is. Nullroute changes them automatically.

| Area | Default | Nullroute |
|---|---|---|
| Credentials | Public default passwords (Wazuh, Shuffle), placeholder secrets (IRIS) | Random secrets generated per install into `.env` (chmod 600, never committed) |
| Network exposure | Indexer, API, databases and debug ports published to the LAN | Bound to localhost or internal Docker networks; LAN sees only the UIs and agent ports |
| Agent enrollment | Any machine that can reach the manager can register | Enrollment password required |
| Endpoint config | Set by hand on each machine | Central agent groups (`windows`, `linux`) managed from the server |
| Tampering | Stopping the agent is a low-priority event | Custom rules alert on agent stop (level 12) and silence (level 10) |
| TLS | IRIS ships a demo key pair published in its repository | Replaced with a certificate generated on the server |
| SOAR → case management | Typically an admin API key | Least-privilege service account that can only create alerts |
| Notifications | Full alert data sent to chat tools | Summary only; evidence stays on the server |
| Host | Open SSH, manual patching | ufw, key-only SSH, no root login, automatic security updates |
| Repository | | Signed commits, gitleaks pre-commit hook, secrets only in `.env` |

## Quick start (Phase 1: detection)

Requirements: Ubuntu Server with Docker and the Compose plugin, 16GB+ RAM recommended.

```bash
git clone https://github.com/abdul48bari/nullroute && cd nullroute
./deploy/wazuh.sh                          # deploys and verifies Wazuh; secrets go to .env
sudo ./deploy/harden-host.sh               # firewall, SSH hardening, automatic updates
```

Enroll endpoints (each asks for `WAZUH_ENROLLMENT_PASSWORD` from the server's `.env`):

```bash
# Linux (Debian/Ubuntu)
sudo ./scripts/enroll-linux.sh <server-ip> <agent-name>
```

```powershell
# Windows (PowerShell as Administrator)
Set-ExecutionPolicy -Scope Process Bypass -Force
.\enroll-windows.ps1 -Manager <server-ip> -AgentName <agent-name>
```

Both scripts are non-interactive when the password is supplied, so they can be pushed with GPO, Intune or Ansible.

## Lessons from the build

Problems found while building and testing, each now handled by the scripts:

- Wazuh 4.14 keeps the API password in two places; changing only `docker-compose.yml` leaves the dashboard disconnected.
- Ubuntu 26.04's apt rejects the legacy keyring import used in most Wazuh guides.
- Sourcing `/etc/os-release` overwrote a `VERSION` variable in the enrollment script and broke the agent install.
- Agents reported "connected" before applying their central config, so logs silently weren't collected. The scripts now wait for the config and verify log collection.
- Shuffle 2.3 auto-starts a pipeline container that tries to bind port 1514, the Wazuh agent port. Disabled explicitly.
- Shuffle's swarm networking broke behind the host firewall and left workflow runs stuck; switched to plain-Docker mode on single-node installs.
- A gitleaks pre-commit hook blocked a commit containing a curl test with Wazuh's public default password; reviewed and allow-listed on that single line with a documented reason.

## Roadmap

| Phase | Scope | Status |
|---|---|---|
| 1 | Wazuh, hardened install, endpoint enrollment, agent groups, tamper rules, host hardening | Done, automated |
| 2 | Shuffle + DFIR-IRIS: alert intake, IRIS alerts, Discord notifications | Working; automation in progress |
| 3 | Enrichment (MISP, VirusTotal, AbuseIPDB) and Velociraptor response, gated by human approval | Planned |
| 4 | Local LLM analyst (Ollama): structured verdicts, ATT&CK mapping, prompt-injection-safe design | Planned |
| 5 | Atomic Red Team scenarios and a Grafana scorecard: detection coverage, MTTD/MTTR, AI verdict accuracy | Planned |
| 6 | Remote endpoints over a WireGuard mesh, one-time enrollment tokens | Planned |
| 7 | Self-pentest and threat model, one-command installer, fleet rollout examples | Planned |

## Screenshots

The pipeline end to end: a Linux endpoint's events in Wazuh, the Shuffle workflow, the alert as Shuffle received it, the resulting IRIS alert and the Discord notification.

| | |
|---|---|
| ![Wazuh events from the Linux endpoint](docs/screenshots/01-wazuh-agent-events.png) | ![Shuffle workflow](docs/screenshots/02-shuffle-workflow.png) |
| ![Wazuh alert received by Shuffle](docs/screenshots/03-shuffle-run.png) | ![IRIS alert](docs/screenshots/04-iris-alert.png) |
| ![Discord notification](docs/screenshots/05-discord-alert.png) | |

## Repository layout

```
deploy/
  wazuh.sh              hardened Wazuh deployment with self-verification
  harden-host.sh        firewall, SSH, automatic updates
  agent-groups/         central endpoint config (windows, linux)
  rules/                Nullroute detection rules
scripts/
  enroll-linux.sh       endpoint enrollment (Debian/Ubuntu)
  enroll-windows.ps1    endpoint enrollment (Windows, installs Sysmon)
.env.example            configuration template; real values live in .env
```

## Scope

Nullroute targets labs, students and small teams (single server, up to a few dozen endpoints). For larger or production deployments, plan for a Wazuh cluster, your own certificates, backups and retention, and a privacy review before monitoring staff devices.

## License

MIT. Nullroute's scripts download and configure Wazuh, Shuffle and DFIR-IRIS, which keep their own licenses.
