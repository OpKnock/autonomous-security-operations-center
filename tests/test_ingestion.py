import pytest

from soc.ingestion import IngestionError, LogIngestPipeline, default_normalize
from soc.audit import AuditLog


def event_json(timestamp, action, account, source="edr"):
    return {
        "timestamp": timestamp,
        "source": source,
        "severity": "low",
        "artifact": account,
        "description": f"{action} for {account}",
        "fields": {"action": action, "account": account, "ip": "10.0.0.5"},
    }


def test_ingest_dict_is_normalized():
    pipeline = LogIngestPipeline()
    event = pipeline.ingest(event_json("2026-01-01T10:00:00Z", "login_failed", "alice"))
    assert event.account == "alice"
    assert event.action == "login_failed"
    assert event.severity == "low"
    assert event.ip == "10.0.0.5"
    assert pipeline.received == 1


def test_ingest_json_string_roundtrip():
    pipeline = LogIngestPipeline()
    raw = '{"ts": "2026-01-01T10:00:00Z", "event_source": "ids", "sev": "high", "indicator": "x", "user": "bob", "fields": {"action": "login_failed"}}'
    event = pipeline.ingest(raw)
    assert event.source == "ids"
    assert event.severity == "high"
    assert event.account == "bob"
    assert event.action == "login_failed"


def test_ingest_defaults_severity_and_unknown_fields():
    pipeline = LogIngestPipeline()
    event = pipeline.ingest({"timestamp": "2026-01-01T10:00:00Z", "artifact": "a"})
    assert event.severity == "medium"
    assert event.action is None


def test_invalid_json_raises_and_is_audited():
    audit = AuditLog()
    pipeline = LogIngestPipeline(audit_log=audit)
    with pytest.raises(IngestionError):
        pipeline.ingest("{not json")
    assert pipeline.failed == 1
    assert pipeline.received == 0
    assert any(e["action"] == "failed" for e in audit.entries)


def test_invalid_severity_coerced_to_medium():
    event = default_normalize({"timestamp": "t", "artifact": "a", "sev": "catastrophic"})
    assert event.severity == "medium"
