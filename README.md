<div align="center">

# 🛡️ Nullroute

**An open-source, hardened-by-default SOC stack: detection, automation and case management deployed with scripts instead of manual setup.**

[![Status](https://img.shields.io/badge/status-work%20in%20progress-orange)](#roadmap)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Wazuh](https://img.shields.io/badge/Wazuh-4.14.11-3595F9)
![Shuffle](https://img.shields.io/badge/Shuffle-2.3.0-F86A3E)
![DFIR-IRIS](https://img.shields.io/badge/DFIR--IRIS-2.4.29-5A3FC0)
![Ubuntu](https://img.shields.io/badge/Ubuntu-26.04%20LTS-E95420?logo=ubuntu&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)

[Overview](#overview) •
[How it works](#how-it-works) •
[Security](#security) •
[Quick start](#quick-start) •
[Screenshots](#screenshots) •
[Roadmap](#roadmap)

</div>

---

<a id="overview"></a>

## 📌 Overview

Nullroute turns a set of well-known open-source security tools into one working SOC pipeline that a student, homelab or small team can deploy in minutes.

- **Detects** suspicious activity on Windows and Linux endpoints with Wazuh, Sysmon and auditd
- **Automates** the response path with Shuffle: every serious alert is processed without manual steps
- **Tracks** alerts in DFIR-IRIS with the full evidence attached
- **Notifies** the analyst on Discord with a short summary
- **Hardens** every component automatically: no default passwords, no exposed internal ports

Coming next: a **local LLM analyst** that triages every alert without sending data off the server, and **automated attack simulation** that measures what the system actually detects.

> [!NOTE]
> **Work in progress.** Phases 1 (detection) and 2 (SOAR and case management) are fully automated and tested from a clean install, with a built-in end-to-end self-test. Next up: enrichment and response. See the [roadmap](#roadmap).

---

<a id="how-it-works"></a>

## ⚙️ How it works

```mermaid
flowchart LR
  subgraph EP["Endpoints"]
    W["Windows<br/>Sysmon + Wazuh agent"]
    L["Linux<br/>auditd + Wazuh agent"]
  end
  subgraph SOC["SOC server"]
    WM["Wazuh manager<br/>rules + agent groups"]
    WI[("Wazuh indexer")]
    WD["Wazuh dashboard"]
    S["Shuffle SOAR"]
    I["DFIR-IRIS"]
  end
  D["Discord"]

  W -- "1514/1515" --> WM
  L -- "1514/1515" --> WM
  WM --> WI --> WD
  WM -- "private network<br/>token-protected webhook" --> S
  S -- "service account API" --> I
  S -- "summary only" --> D
```

**Example: an attacker disables the security agent on an endpoint**

| Step | Component | What happens |
|:---:|---|---|
| 1 | Wazuh | Custom rule `100101` fires (level 12, MITRE ATT&CK T1562.001) |
| 2 | Shuffle | Receives the alert on a token-protected webhook over an internal Docker network |
| 3 | DFIR-IRIS | An alert is opened as **High**, tagged `rule-100101` and `mitre-T1562.001`, with the full Wazuh event attached |
| 4 | Discord | The analyst gets a summary card with the IRIS alert number |

No manual step between the event on the endpoint and the notification.

Wazuh alert levels map to IRIS severities: **10–11 → Medium**, **12–13 → High**, **14+ → Critical**. Only alerts at level 10 and above are forwarded (configurable with `WAZUH_ALERT_LEVEL`).

---

## 🧰 Tech stack

| Component | Role | Version |
|---|---|---|
| [Wazuh](https://wazuh.com) | SIEM, detection rules, agent management | 4.14.11 |
| [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) | Windows endpoint telemetry (SwiftOnSecurity config) | latest |
| [auditd](https://man7.org/linux/man-pages/man8/auditd.8.html) | Linux command execution logging | distro |
| [Shuffle](https://shuffler.io) | SOAR: workflow automation | 2.3.0 |
| [DFIR-IRIS](https://dfir-iris.org) | Alert triage and case management | 2.4.29 |
| [Docker Compose](https://docs.docker.com/compose/) | Deployment of every server component | latest |
| [gitleaks](https://github.com/gitleaks/gitleaks) | Secret scanning on every commit | latest |

---

<a id="security"></a>

## 🔐 Security by default

Every component ships with defaults that are unsafe to run as-is. Nullroute changes them automatically.

| Area | Upstream default | Nullroute |
|---|---|---|
| 🔑 Credentials | Public default passwords (Wazuh, Shuffle), placeholder secrets (IRIS) | Random secrets generated per install into `.env` (chmod 600, never committed) |
| 🌐 Network exposure | Indexer, API, databases and debug ports published to the LAN | Bound to localhost or internal Docker networks; the LAN sees only the UIs and agent ports |
| 🪪 Agent enrollment | Any machine that can reach the manager can register | Enrollment password required |
| 🗂️ Endpoint config | Configured by hand on each machine | Central agent groups (`windows`, `linux`) managed from the server |
| 🚨 Tampering | Stopping the agent is a low-priority event | Custom rules alert on agent stop (level 12) and silence (level 10) |
| 📜 TLS | IRIS ships a demo key pair published in its repository | Replaced with a certificate generated on the server |
| 🪝 SOAR webhook | Anyone who learns the webhook URL can trigger the workflow | A random token header is required; requests without it are rejected (401), verified at install |
| 🤖 SOAR → case management | Typically an admin API key | Least-privilege service account that can only create alerts |
| 💬 Notifications | Full alert data sent to chat tools | Summary only; evidence stays on the server |
| 🖥️ Host | Open SSH, manual patching | ufw, key-only SSH, no root login, automatic security updates |
| 📦 Repository | | Signed commits, gitleaks pre-commit hook, secrets only in `.env` |

---

<a id="quick-start"></a>

## 🚀 Quick start

> [!IMPORTANT]
> Requirements: Ubuntu Server with Docker and the Compose plugin, **16 GB+ RAM** recommended (the full stack uses about 11 GB).

**1. Deploy the server**

```bash
git clone https://github.com/abdul48bari/nullroute && cd nullroute
./deploy/wazuh.sh                 # deploys and verifies Wazuh; secrets are written to .env
sudo ./deploy/harden-host.sh      # firewall, SSH hardening, automatic security updates
```

**2. Deploy SOAR and case management**

```bash
./deploy/iris.sh        # DFIR-IRIS with generated secrets, own TLS cert and an API-only service account
./deploy/shuffle.sh     # Shuffle with internal ports on localhost and the default password replaced
./deploy/soar-link.sh   # imports the workflow, protects the webhook, connects Wazuh, runs a self-test
```

`soar-link.sh` asks for an optional Discord webhook URL (input is hidden; press Enter to skip). It finishes by sending a test alert through the whole pipeline and confirming it arrives in IRIS.

**3. Enroll endpoints.** Each script asks for `WAZUH_ENROLLMENT_PASSWORD` from the server's `.env`.

<table>
<tr><th>🐧 Linux (Debian / Ubuntu)</th><th>🪟 Windows (PowerShell as Administrator)</th></tr>
<tr>
<td>

```bash
sudo ./scripts/enroll-linux.sh \
  <server-ip> <agent-name>
```

</td>
<td>

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\enroll-windows.ps1 -Manager <server-ip> `
  -AgentName <agent-name>
```

</td>
</tr>
</table>

Both scripts run unattended when the password is supplied, so they can be rolled out with GPO, Intune or Ansible.

---

<a id="screenshots"></a>

## 📸 Screenshots

**Wazuh: events from an enrolled Linux endpoint**

<img src="docs/screenshots/01-wazuh-agent-events.png" alt="Wazuh events from the Linux endpoint" width="100%">

**Shuffle: the alert intake workflow (webhook → record → IRIS → Discord)**

<img src="docs/screenshots/02-shuffle-workflow.png" alt="Shuffle workflow" width="100%">

**Shuffle: a real Wazuh alert received by the workflow**

<img src="docs/screenshots/03-shuffle-run.png" alt="Wazuh alert received by Shuffle" width="100%">

**DFIR-IRIS: the alert created automatically from the Wazuh event**

<img src="docs/screenshots/04-iris-alert.png" alt="IRIS alert" width="100%">

**Discord: the analyst notification**

<img src="docs/screenshots/05-discord-alert.png" alt="Discord notification" width="100%">

---

<a id="roadmap"></a>

## 🗺️ Roadmap

| Phase | Scope | Status |
|:---:|---|:---:|
| 1 | Wazuh, hardened install, endpoint enrollment, agent groups, tamper rules, host hardening | ✅ Done |
| 2 | Shuffle + DFIR-IRIS: token-protected alert intake, severity mapping, IRIS alerts, Discord notifications, self-test | ✅ Done |
| 3 | Enrichment (MISP, VirusTotal, AbuseIPDB) and Velociraptor response with human approval | ⏳ Planned |
| 4 | Local LLM analyst (Ollama): structured verdicts, ATT&CK mapping, prompt-injection-safe design | ⏳ Planned |
| 5 | Atomic Red Team scenarios and a Grafana scorecard: detection coverage, MTTD/MTTR, AI accuracy | ⏳ Planned |
| 6 | Remote endpoints over a WireGuard mesh, one-time enrollment tokens | ⏳ Planned |
| 7 | Self-pentest and threat model, one-command installer, fleet rollout examples | ⏳ Planned |

---

## 🧪 Lessons from the build

Problems found while building and testing, each now handled by the scripts.

<details>
<summary><b>Show all</b></summary>

- Wazuh 4.14 keeps the API password in two places; changing only `docker-compose.yml` leaves the dashboard disconnected.
- Ubuntu 26.04's apt rejects the legacy keyring import used in most Wazuh guides.
- Sourcing `/etc/os-release` overwrote a `VERSION` variable in the enrollment script and broke the agent install.
- Agents reported "connected" before applying their central config, so logs silently weren't collected. The scripts now wait for the config and verify log collection.
- Shuffle 2.3 auto-starts a pipeline container that tries to bind port 1514, the Wazuh agent port. Disabled explicitly.
- Shuffle's swarm networking broke behind the host firewall and left workflow runs stuck; single-node installs use plain-Docker mode.
- `docker compose restart` did not re-copy the mounted Wazuh config into the live one, so the integration silently never loaded. The installer now updates and checks the **live** config.
- IRIS blocks interactive login for service accounts, so the service account and its API key are created through the admin API.
- A health check using `set -o pipefail` with `wazuh-control status | grep -q` reported a running service as down: `grep -q` exits at the first match and the status command gets SIGPIPE. (`grep >/dev/null` behaves the same on GNU grep.) Checks now capture the output first, then match.
- A gitleaks pre-commit hook blocked a commit containing a test with Wazuh's public default password; reviewed and allow-listed on that single line with a documented reason.

</details>

---

## 📁 Repository layout

```
nullroute/
├── deploy/
│   ├── wazuh.sh            # hardened Wazuh deployment with self-verification
│   ├── harden-host.sh      # firewall, SSH hardening, automatic updates
│   ├── iris.sh             # hardened DFIR-IRIS + API-only service account
│   ├── shuffle.sh          # hardened Shuffle (single-node, plain Docker)
│   ├── soar-link.sh        # Wazuh → Shuffle → IRIS → Discord, with self-test
│   ├── agent-groups/       # central endpoint config (windows, linux)
│   └── rules/              # Nullroute detection rules
├── integrations/
│   └── custom-nullroute-shuffle.py  # Wazuh integration: severity, MITRE tags, webhook token
├── workflows/
│   └── wazuh-alert-intake.json      # Shuffle workflow template (no secrets)
├── scripts/
│   ├── enroll-linux.sh     # endpoint enrollment (Debian / Ubuntu)
│   └── enroll-windows.ps1  # endpoint enrollment (Windows, installs Sysmon)
├── docs/screenshots/
└── .env.example            # configuration template; real values live in .env
```

---

## 📏 Scope

Nullroute targets labs, students and small teams: a single server and up to a few dozen endpoints. For larger or production deployments, plan for a Wazuh cluster, your own certificates, backups and retention, and a privacy review before monitoring staff devices.

## 📄 License

[MIT](LICENSE). Nullroute's scripts download and configure Wazuh, Shuffle and DFIR-IRIS, which keep their own licenses.

<div align="center">
<sub>Built by <a href="https://github.com/abdul48bari">Abdul Bari</a></sub>
</div>
