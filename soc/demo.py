"""Demo: feed a realistic attack stream through the autonomous SOC."""

import time

from .soc import SOC


def attack_stream(account="alice", attacker_ip="203.0.113.66"):
    base = "2026-08-01T09:00:{:02d}Z"
    for i in range(6):
        yield {
            "timestamp": base.format(i),
            "source": "auth-proxy",
            "severity": "low",
            "artifact": account,
            "description": "login_failed",
            "fields": {"action": "login_failed", "account": account, "ip": attacker_ip},
        }
    yield {
        "timestamp": base.format(7),
        "source": "auth-proxy",
        "severity": "medium",
        "artifact": account,
        "description": "login_success",
        "fields": {"action": "login_success", "account": account, "ip": attacker_ip},
    }


def main():
    soc = SOC()
    for raw in attack_stream():
        event, alerts, incidents = soc.process_event(raw)
        time.sleep(0.05)
    for incident in incidents:
        print(f"case #{incident['case_id']}: {incident['alert']['rule']} score={incident['score']['score']} ({incident['score']['severity']})")
        for action in incident["actions"]:
            print(f"  - {action['action']}: {action['status']}")
    print(f"open cases: {len(soc.cases.list_cases(status='open'))}")
    soc.close()


if __name__ == "__main__":
    main()
