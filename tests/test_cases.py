import pytest

from soc.cases import CaseStore
from soc.correlation import Alert


def make_alert(rule="brute_force", artifact="alice", n_events=2):
    return Alert(
        rule=rule,
        severity="medium",
        artifact=artifact,
        events=_events(n_events),
    )


def _events(n):
    from soc.ingestion import Event

    return [
        Event(
            timestamp=f"2026-01-01T10:00:0{i}Z",
            source="edr",
            severity="low",
            artifact="alice",
            description="login_failed",
            fields={"action": "login_failed", "account": "alice"},
        )
        for i in range(n)
    ]


def test_create_case_and_lifecycle():
    store = CaseStore()
    case_id = store.create_case(make_alert(), score=6.5)
    case = store.get_case(case_id)
    assert case["status"] == "open"
    assert case["score"] == 6.5
    assert case["rule"] == "brute_force"
    assert len(case["timeline"]) == 1
    assert case["timeline"][0]["event"] == "created"


def test_events_attached_to_case():
    store = CaseStore()
    alert = make_alert()
    case_id = store.create_case(alert)
    case = store.get_case(case_id)
    assert len(case["events"]) == 2


def test_assign_and_owner_tracking():
    store = CaseStore()
    case_id = store.create_case(make_alert())
    store.assign(case_id, "analyst-1")
    case = store.get_case(case_id)
    assert case["owner"] == "analyst-1"
    assert any(t["event"] == "assigned" for t in case["timeline"])


def test_status_transitions():
    store = CaseStore()
    case_id = store.create_case(make_alert())
    store.set_status(case_id, "in_progress")
    store.resolve(case_id, note="contained")
    store.close_case(case_id, note="postmortem done")
    case = store.get_case(case_id)
    assert case["status"] == "closed"
    events = [t["event"] for t in case["timeline"]]
    assert "status_changed:in_progress" in events
    assert "status_changed:resolved" in events
    assert "status_changed:closed" in events


def test_invalid_status_rejected():
    store = CaseStore()
    case_id = store.create_case(make_alert())
    with pytest.raises(ValueError):
        store.set_status(case_id, "bogus")


def test_list_cases_filters_by_status():
    store = CaseStore()
    a = store.create_case(make_alert(artifact="alice"))
    b = store.create_case(make_alert(artifact="bob"))
    store.resolve(b)
    assert {c["id"] for c in store.list_cases(status="open")} == {a}
    assert {c["id"] for c in store.list_cases(status="resolved")} == {b}
    assert len(store.list_cases()) == 2


def test_missing_case_returns_none():
    store = CaseStore()
    assert store.get_case(999) is None
