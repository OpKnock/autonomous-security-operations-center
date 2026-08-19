from soc.correlation import Alert, CorrelationEngine
from soc.ingestion import default_normalize
from soc.triage import (
    EnrichmentSource,
    SeverityScorer,
    TriageEnricher,
    severity_label,
)


def mk(action, account=None, ip="10.0.0.5", host="host-01", destination=None, i=0):
    import datetime

    ts = (
        datetime.datetime(2026, 1, 1, 10, 0, 0, tzinfo=datetime.timezone.utc)
        + datetime.timedelta(seconds=i)
    ).isoformat()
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


def brute_force_alert(n=5):
    engine = CorrelationEngine()
    alerts = []
    for i in range(n):
        alerts.extend(engine.feed(default_normalize(mk("login_failed", "alice", i=i))))
    return alerts[0]


def test_enricher_adds_findings_from_indicators():
    alert = brute_force_alert()
    enricher = TriageEnricher()
    result = enricher.enrich(alert)
    assert any(k.startswith("ip:10.0.0.5") for k in result["findings"])
    assert any(k.startswith("account:alice") for k in result["findings"])
    assert "threat_intel" in result["findings"][next(iter(result["findings"]))]


def test_enricher_uses_custom_sources():
    source = EnrichmentSource("registry", lambda kind, value: {"asset_value": 9.0})
    alert = brute_force_alert()
    enricher = TriageEnricher(sources=[source])
    result = enricher.enrich(alert)
    assert result["findings"]["ip:10.0.0.5"]["registry"]["asset_value"] == 9.0


def test_scorer_returns_score_and_label_in_range():
    alert = brute_force_alert()
    scorer = SeverityScorer()
    result = scorer.score(alert)
    assert 0.0 <= result["score"] <= 10.0
    assert result["severity"] == severity_label(result["score"])


def test_high_asset_and_bad_reputation_raise_score():
    alert = brute_force_alert()
    scorer = SeverityScorer()
    baseline = scorer.score(alert)
    enrichment = {
        "findings": {
            "host:payments-db-01": {
                "asset_registry": {"asset_value": 10.0, "is_critical_asset": True},
                "threat_intel": {"reputation": 0.9},
            }
        }
    }
    elevated = scorer.score(alert, enrichment)
    assert elevated["score"] > baseline["score"]


def test_event_count_increases_score():
    from soc.ingestion import Event

    def ev(i, action="login_failed"):
        return Event(
            timestamp=f"2026-01-01T10:00:{i:02d}Z",
            source="edr",
            severity="low",
            artifact="alice",
            description="x",
            fields={"action": action, "account": "alice", "ip": "10.0.0.5"},
        )

    scorer = SeverityScorer()
    small = Alert(
        rule="brute_force", severity="medium", artifact="alice", events=[ev(i) for i in range(5)]
    )
    big = Alert(
        rule="brute_force", severity="medium", artifact="alice", events=[ev(i) for i in range(20)]
    )
    assert scorer.score(big)["score"] > scorer.score(small)["score"]


def test_severity_labels_are_monotonic():
    assert severity_label(2.0) == "low"
    assert severity_label(5.0) == "medium"
    assert severity_label(7.0) == "high"
    assert severity_label(9.5) == "critical"


def test_critical_asset_alert_escalates_severity():
    alert = Alert(rule="account_compromise", severity="high", artifact="auth-prod-01")
    scorer = SeverityScorer()
    enrichment = {
        "findings": {
            "account:admin": {
                "asset_registry": {"asset_value": 10.0, "is_critical_asset": True}
            }
        }
    }
    assert scorer.score(alert, enrichment)["severity"] == "critical"
