import json
import urllib.request

from soc.dashboard import SOCDashboard
from soc.soc import SOC
from soc.ingestion import default_normalize


def login_failed(account, i):
    return {
        "timestamp": f"2026-01-01T10:00:{i:02d}Z",
        "source": "edr",
        "severity": "low",
        "artifact": account,
        "description": "login_failed",
        "fields": {"action": "login_failed", "account": account},
    }


def test_dashboard_serves_index_and_api():
    soc = SOC(approval_required=False)
    for i in range(5):
        soc.process_event(login_failed("alice", i))
    dashboard = SOCDashboard(soc).start()
    try:
        base = dashboard.url()
        with urllib.request.urlopen(f"{base}/", timeout=5) as resp:
            html = resp.read().decode()
        assert "Autonomous SOC Dashboard" in html
        assert "brute_force" in html

        with urllib.request.urlopen(f"{base}/api/alerts", timeout=5) as resp:
            alerts = json.loads(resp.read())
        assert len(alerts) == 1
        assert alerts[0]["rule"] == "brute_force"

        with urllib.request.urlopen(f"{base}/api/cases", timeout=5) as resp:
            cases = json.loads(resp.read())
        assert len(cases) == 1
        assert cases[0]["status"] == "open"

        with urllib.request.urlopen(f"{base}/api/events", timeout=5) as resp:
            events = json.loads(resp.read())
        assert len(events) == 5

        with urllib.request.urlopen(f"{base}/api/audit", timeout=5) as resp:
            audit = json.loads(resp.read())
        assert any(e["action"] == "alert_created" for e in audit)
        assert any(e["action"] == "case_created" for e in audit)
    finally:
        dashboard.stop()
    soc.close()


def test_dashboard_404_on_unknown_route():
    soc = SOC()
    dashboard = SOCDashboard(soc).start()
    try:
        import urllib.error

        try:
            urllib.request.urlopen(f"{dashboard.url()}/api/nope", timeout=5)
            raise AssertionError("expected 404")
        except urllib.error.HTTPError as exc:
            assert exc.code == 404
    finally:
        dashboard.stop()
    soc.close()
