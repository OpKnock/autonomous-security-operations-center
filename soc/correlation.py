import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .audit import AuditLog


def _ts_seconds(timestamp):
    try:
        return datetime.fromisoformat(timestamp.replace("Z", "+00:00")).timestamp()
    except (ValueError, TypeError):
        return time.time()


@dataclass
class Rule:
    name: str
    description: str
    severity: str
    window: float
    threshold: int
    group_key: callable
    condition: callable
    artifact_field: str = "account"

    def matches(self, events):
        return self.condition(events)


@dataclass
class Alert:
    rule: str
    severity: str
    artifact: str
    events: list = field(default_factory=list)
    detected_at: str = ""

    def to_dict(self):
        return {
            "rule": self.rule,
            "severity": self.severity,
            "artifact": self.artifact,
            "detected_at": self.detected_at,
            "event_count": len(self.events),
            "events": [e.to_dict() for e in self.events],
        }


def _failed_login_count(events):
    return sum(1 for e in events if e.action == "login_failed")


def _compromise_sequence(events):
    failed_seen = False
    for e in events:
        if e.action == "login_failed":
            failed_seen = True
        elif e.action == "login_success" and failed_seen:
            return True
    return False


def _beaconing(events):
    return len(events) >= 5 and all(e.action == "outbound_connection" for e in events)


def default_rules():
    return [
        Rule(
            name="brute_force",
            description="Multiple failed logins for the same account within the window",
            severity="medium",
            window=300,
            threshold=5,
            group_key=lambda e: e.account,
            condition=lambda events: _failed_login_count(events) >= 5,
            artifact_field="account",
        ),
        Rule(
            name="account_compromise",
            description="Failed logins followed by a successful login for the same account",
            severity="high",
            window=600,
            threshold=4,
            group_key=lambda e: e.account,
            condition=lambda events: (
                _failed_login_count(events) >= 3 and _compromise_sequence(events)
            ),
            artifact_field="account",
        ),
        Rule(
            name="outbound_beaconing",
            description="Regular outbound connections from one host to the same destination",
            severity="high",
            window=900,
            threshold=5,
            group_key=lambda e: e.destination,
            condition=_beaconing,
            artifact_field="destination",
        ),
    ]


class CorrelationEngine:
    def __init__(self, rules=None, audit_log=None, now=None):
        self.rules = list(rules if rules is not None else default_rules())
        self._windows = {rule.name: {} for rule in self.rules}
        self._alerts = []
        self._audit = audit_log if audit_log is not None else AuditLog()
        self._now = now or (lambda: datetime.now(timezone.utc).isoformat())

    def feed(self, event):
        fired = []
        ts = _ts_seconds(event.timestamp)
        for rule in self.rules:
            key = rule.group_key(event)
            if key is None:
                continue
            groups = self._windows[rule.name]
            bucket = groups.get(key, [])
            bucket = [e for e in bucket if _ts_seconds(e.timestamp) >= ts - rule.window]
            bucket.append(event)
            groups[key] = bucket
            if len(bucket) >= rule.threshold and rule.matches(bucket):
                alert = Alert(
                    rule=rule.name,
                    severity=rule.severity,
                    artifact=str(getattr(event, rule.artifact_field) or key),
                    events=list(bucket),
                    detected_at=self._now(),
                )
                self._alerts.append(alert)
                self._audit.log("correlation", "alert_created", payload=alert.to_dict())
                fired.append(alert)
                groups[key] = []
        return fired

    @property
    def alerts(self):
        return list(self._alerts)
