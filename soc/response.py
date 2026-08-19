from dataclasses import dataclass

from .audit import AuditLog


@dataclass(frozen=True)
class ActionDef:
    name: str
    description: str
    impact: str
    requires_approval: bool


SAFE_ACTIONS = {
    "rate_limit_trigger": ActionDef(
        name="rate_limit_trigger",
        description="Trigger rate limiting for the affected account or source IP at the gateway",
        impact="safe",
        requires_approval=True,
    ),
    "quarantine_suggestion": ActionDef(
        name="quarantine_suggestion",
        description="Suggestion to isolate the affected host from the network",
        impact="destructive",
        requires_approval=True,
    ),
    "blocklist_suggestion": ActionDef(
        name="blocklist_suggestion",
        description="Suggestion to block an indicator on the perimeter firewall",
        impact="destructive",
        requires_approval=True,
    ),
    "notify": ActionDef(
        name="notify",
        description="Notify the on-call analyst",
        impact="safe",
        requires_approval=False,
    ),
    "collect_forensics": ActionDef(
        name="collect_forensics",
        description="Collect forensic evidence from the affected host",
        impact="safe",
        requires_approval=False,
    ),
}


class ActionRunner:
    def __init__(self, audit_log=None, approval_required=True, actions=None):
        self._audit = audit_log if audit_log is not None else AuditLog()
        self.approval_required = approval_required
        self._actions = dict(actions if actions is not None else SAFE_ACTIONS)
        self.executed = []
        self.suggested = []

    def register(self, action_def):
        self._actions[action_def.name] = action_def

    def run(self, name, incident, approved=False, justification=None):
        action = self._actions.get(name)
        if action is None:
            raise KeyError(f"unknown action: {name}")
        if action.requires_approval and self.approval_required and not approved:
            self.suggested.append((name, incident))
            self._audit.log(
                "response",
                f"{name}_suggested",
                payload={"incident": incident},
                justification="destructive action requires analyst approval",
            )
            return {"action": name, "status": "suggested", "executed": False}
        self.executed.append((name, incident))
        self._audit.log(
            "response",
            f"{name}_executed",
            payload={"incident": incident},
            justification=justification or "simulated log-only action",
        )
        return {"action": name, "status": "executed", "executed": True, "log_only": True}

    @property
    def audit(self):
        return self._audit
