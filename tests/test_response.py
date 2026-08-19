from soc.audit import AuditLog
from soc.playbooks import PlaybookEngine
from soc.response import ActionRunner


def test_runner_records_safe_action_without_approval():
    audit = AuditLog()
    runner = ActionRunner(audit_log=audit)
    result = runner.run("notify", incident={"case_id": 1})
    assert result["executed"] is True
    assert result["log_only"] is True
    assert ("notify", {"case_id": 1}) in runner.executed
    assert any(e["action"] == "notify_executed" for e in audit.entries)


def test_runner_gates_destructive_action_without_approval():
    audit = AuditLog()
    runner = ActionRunner(audit_log=audit)
    result = runner.run("quarantine_suggestion", incident={"case_id": 2})
    assert result["executed"] is False
    assert result["status"] == "suggested"
    assert runner.executed == []
    assert ("quarantine_suggestion", {"case_id": 2}) in runner.suggested
    assert any(e["action"] == "quarantine_suggestion_suggested" for e in audit.entries)


def test_runner_executes_destructive_action_with_approval():
    audit = AuditLog()
    runner = ActionRunner(audit_log=audit)
    result = runner.run("blocklist_suggestion", incident={"case_id": 3}, approved=True)
    assert result["executed"] is True
    assert ("blocklist_suggestion", {"case_id": 3}) in runner.executed
    assert any(e["action"] == "blocklist_suggestion_executed" for e in audit.entries)


def test_unknown_action_raises():
    runner = ActionRunner()
    try:
        runner.run("rm -rf /", {"case_id": 1})
        raise AssertionError("expected KeyError")
    except KeyError:
        pass


def test_approval_can_be_disabled():
    runner = ActionRunner(approval_required=False)
    result = runner.run("quarantine_suggestion", {"case_id": 4})
    assert result["executed"] is True


def test_playbook_executes_steps_and_honors_approvals():
    audit = AuditLog()
    engine = PlaybookEngine(runner=ActionRunner(audit_log=audit))
    results = engine.execute("account_compromise", incident={"case_id": 5})
    assert len(results) == 3
    assert results[0]["status"] == "suggested"
    assert results[1]["status"] == "suggested"
    assert results[2]["executed"] is True
    assert engine.runner.executed == [("notify", {"case_id": 5})]


def test_playbook_with_approval_executes_destructive_steps():
    audit = AuditLog()
    engine = PlaybookEngine(runner=ActionRunner(audit_log=audit))
    results = engine.execute(
        "outbound_beaconing",
        incident={"case_id": 6},
        approved={"quarantine_suggestion": True, "blocklist_suggestion": True},
    )
    executed = [r for r in results if r["executed"]]
    assert len(executed) == 3
    assert len(engine.runner.suggested) == 0


def test_playbook_unknown_rule_does_nothing():
    engine = PlaybookEngine()
    assert engine.execute("mystery_rule", {"case_id": 7}) == []
