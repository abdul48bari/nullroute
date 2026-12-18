#!/usr/bin/env python3
"""Nullroute: Wazuh -> Shuffle integration.

Run by wazuh-integratord for every alert at or above the configured level:
    custom-nullroute-shuffle <alert_file> <api_key> <hook_url> [debug] [options_file] [timeout] [retries]

Why a custom integration instead of Wazuh's built-in "shuffle" one:
  * it authenticates to the Shuffle webhook with a token header
    (the webhook rejects requests without it), and
  * it builds the IRIS alert and the Discord card here, with json.dumps,
    so alert titles containing quotes or newlines can't break the JSON
    that Shuffle forwards.
"""
import json
import sys
import time
import urllib.error
import urllib.request

LOG_FILE = "/var/ossec/logs/integrations.log"
IRIS_CUSTOMER_ID = 1          # the default customer created by a fresh DFIR-IRIS install
IRIS_STATUS_NEW = 2

# Wazuh rule level -> (IRIS severity id, label, Discord colour)
SEVERITY = [
    (14, 6, "Critical", 10038562),
    (12, 5, "High", 15158332),
    (10, 4, "Medium", 15105570),
    (0, 3, "Low", 9807270),
]


def log(message):
    try:
        with open(LOG_FILE, "a") as fh:
            fh.write(f"{time.strftime('%Y/%m/%d %H:%M:%S')} custom-nullroute-shuffle: {message}\n")
    except OSError:
        pass


def severity_for(level):
    for minimum, iris_id, label, colour in SEVERITY:
        if level >= minimum:
            return iris_id, label, colour
    return SEVERITY[-1][1:]


def build_payload(alert):
    rule = alert.get("rule") or {}
    agent = alert.get("agent") or {}

    level = int(rule.get("level") or 0)
    rule_id = str(rule.get("id", ""))
    title = str(rule.get("description") or "Wazuh alert")[:250]
    agent_name = str(agent.get("name") or "unknown")
    mitre = (rule.get("mitre") or {}).get("id") or []
    iris_severity, label, colour = severity_for(level)

    description = f"Wazuh rule {rule_id} (level {level}) on agent {agent_name}."
    if mitre:
        description += " MITRE ATT&CK: " + ", ".join(mitre) + "."

    tags = ["wazuh", "nullroute", f"rule-{rule_id}"] + [f"mitre-{t}" for t in mitre]

    return {
        "title": title,
        "rule_id": rule_id,
        "level": level,
        "severity": label,
        "agent": agent_name,
        "id": str(alert.get("id", "")),
        "timestamp": alert.get("timestamp", ""),
        # Sent as-is to IRIS by the workflow's create_iris_alert node.
        "iris_alert": {
            "alert_title": title,
            "alert_description": description,
            "alert_source": "Wazuh",
            "alert_source_ref": str(alert.get("id", "")),
            "alert_severity_id": iris_severity,
            "alert_status_id": IRIS_STATUS_NEW,
            "alert_customer_id": IRIS_CUSTOMER_ID,
            "alert_tags": ",".join(tags),
            "alert_source_content": alert,
        },
        # Summary only: full evidence stays in IRIS, on the server.
        "discord_embed": {
            "title": title,
            "description": f"Endpoint: {agent_name}\nRule: {rule_id} (level {level}, {label})",
            "color": colour,
        },
        "all_fields": alert,
    }


def main(argv):
    if len(argv) < 4:
        log("missing arguments (expected alert_file api_key hook_url)")
        return 1

    alert_file, token, hook_url = argv[1], argv[2], argv[3]
    try:
        with open(alert_file) as fh:
            alert = json.load(fh)
    except (OSError, ValueError) as exc:
        log(f"could not read alert file {alert_file}: {exc}")
        return 1

    body = json.dumps(build_payload(alert)).encode()
    request = urllib.request.Request(
        hook_url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "X-Nullroute-Token": token},
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            if response.status >= 300:
                log(f"alert {alert.get('id')} rejected: HTTP {response.status}")
                return 1
    except urllib.error.HTTPError as exc:
        log(f"alert {alert.get('id')} rejected: HTTP {exc.code}")
        return 1
    except (urllib.error.URLError, OSError) as exc:
        log(f"alert {alert.get('id')} not delivered: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
