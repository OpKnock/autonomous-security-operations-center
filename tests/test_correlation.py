from datetime import datetime, timedelta, timezone

from soc.correlation import CorrelationEngine
from soc.ingestion import default_normalize


def mk(action, account=None, ip="10.0.0.5", ts=None, host="host-01", destination=None, i=0):
    if ts is None:
        base = datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)
        ts = (base + timedelta(seconds=i)).isoformat()
    artifact = account or destination or host
    return {
        "timestamp": ts,
        "source": "edr",
        "severity": "low",
        "artifact": artifact,
        "description": action,
        "fields": {
            "action": action,
            "account": account,
            "ip": ip,
            "host": host,
            "destination": destination,
        },
    }


def feed_all(engine, events):
    fired = []
    for raw in events:
        fired.extend(engine.feed(default_normalize(raw)))
    return fired


def test_brute_force_rule_fires_on_five_failures():
    engine = CorrelationEngine()
    events = [mk("login_failed", "alice", i=i) for i in range(5)]
    alerts = feed_all(engine, events)
    assert len(alerts) == 1
    assert alerts[0].rule == "brute_force"
    assert alerts[0].artifact == "alice"
    assert len(alerts[0].events) == 5


def test_brute_force_does_not_fire_below_threshold():
    engine = CorrelationEngine()
    events = [mk("login_failed", "alice", i=i) for i in range(4)]
    assert feed_all(engine, events) == []


def test_failures_across_accounts_do_not_aggregate():
    engine = CorrelationEngine()
    events = [mk("login_failed", "alice", i=i) for i in range(3)]
    events += [mk("login_failed", "bob", i=i + 10) for i in range(3)]
    assert feed_all(engine, events) == []


def test_account_compromise_fires_on_failures_then_success():
    engine = CorrelationEngine()
    events = [mk("login_failed", "carol", i=i) for i in range(3)]
    events.append(mk("login_success", "carol", i=4))
    alerts = feed_all(engine, events)
    assert len(alerts) == 1
    assert alerts[0].rule == "account_compromise"
    assert alerts[0].severity == "high"


def test_success_before_failures_does_not_fire_compromise():
    engine = CorrelationEngine()
    events = [mk("login_success", "dave", i=0)]
    events += [mk("login_failed", "dave", i=i) for i in range(1, 5)]
    assert feed_all(engine, events) == []


def test_beaconing_fires_on_regular_outbound_connections():
    engine = CorrelationEngine()
    events = [mk("outbound_connection", destination="evil.example.com", i=i) for i in range(5)]
    alerts = feed_all(engine, events)
    assert len(alerts) == 1
    assert alerts[0].rule == "outbound_beaconing"
    assert alerts[0].artifact == "evil.example.com"


def test_beaconing_needs_same_destination():
    engine = CorrelationEngine()
    events = [
        mk("outbound_connection", destination=f"d{i}.example.com", i=i) for i in range(5)
    ]
    assert feed_all(engine, events) == []


def test_window_expiry_prevents_alert_for_stale_events():
    engine = CorrelationEngine()
    old = [mk("login_failed", "erin", ts="2026-01-01T09:00:00Z", i=i) for i in range(4)]
    recent = mk("login_failed", "erin", ts="2026-01-01T10:00:00Z", i=0)
    assert feed_all(engine, old + [recent]) == []


def test_alert_repeats_after_window_reset():
    engine = CorrelationEngine()
    first = [mk("login_failed", "frank", i=i) for i in range(5)]
    alerts = feed_all(engine, first)
    assert len(alerts) == 1
    second = [mk("login_failed", "frank", i=i + 600) for i in range(5)]
    alerts = feed_all(engine, second)
    assert len(alerts) == 1
    assert len(engine.alerts) == 2
