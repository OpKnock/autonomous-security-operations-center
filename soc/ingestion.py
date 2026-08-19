import json
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .audit import AuditLog

SEVERITIES = ("low", "medium", "high", "critical")


class IngestionError(Exception):
    pass


@dataclass
class Event:
    timestamp: str
    source: str
    severity: str
    artifact: str
    description: str
    fields: dict = field(default_factory=dict)

    @property
    def account(self):
        return self.fields.get("account")

    @property
    def ip(self):
        return self.fields.get("ip") or self.fields.get("src_ip")

    @property
    def host(self):
        return self.fields.get("host")

    @property
    def destination(self):
        return self.fields.get("destination") or self.fields.get("dst_host")

    @property
    def action(self):
        return self.fields.get("action")

    def to_dict(self):
        return {
            "timestamp": self.timestamp,
            "source": self.source,
            "severity": self.severity,
            "artifact": self.artifact,
            "description": self.description,
            "fields": dict(self.fields),
        }


_ALIASES = {
    "ts": "timestamp",
    "time": "timestamp",
    "event_time": "timestamp",
    "src": "source",
    "event_source": "source",
    "sev": "severity",
    "severity_level": "severity",
    "indicator": "artifact",
    "artifact_value": "artifact",
    "msg": "description",
    "message": "description",
    "user": "account",
    "username": "account",
    "src_ip": "ip",
    "source_ip": "ip",
    "dst_host": "destination",
    "destination_host": "destination",
}


def default_normalize(raw, source="generic"):
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise IngestionError(f"invalid JSON payload: {exc}") from exc
    if not isinstance(raw, dict):
        raise IngestionError(f"payload must be a JSON object, got {type(raw).__name__}")

    normalized = {}
    for key, value in raw.items():
        target = _ALIASES.get(key, key)
        if target not in normalized:
            normalized[target] = value

    timestamp = normalized.get("timestamp") or datetime.now(timezone.utc).isoformat()
    severity = str(normalized.get("severity") or "medium").lower()
    if severity not in SEVERITIES:
        severity = "medium"
    fields = dict(raw.get("fields", {}))
    fields.setdefault("action", normalized.get("action"))
    fields.setdefault("account", normalized.get("account"))
    fields.setdefault("ip", normalized.get("ip"))
    fields.setdefault("host", normalized.get("host"))
    fields.setdefault("destination", normalized.get("destination"))
    for key in ("account", "ip", "host", "destination", "action"):
        if fields.get(key) is None:
            fields.pop(key, None)

    return Event(
        timestamp=timestamp,
        source=str(normalized.get("source") or source),
        severity=severity,
        artifact=str(normalized.get("artifact") or "unknown"),
        description=str(normalized.get("description") or ""),
        fields={k: v for k, v in fields.items() if v is not None},
    )


class LogIngestPipeline:
    def __init__(self, audit_log=None, normalize=None):
        self._events = []
        self._audit = audit_log if audit_log is not None else AuditLog()
        self._normalize = normalize or default_normalize
        self.received = 0
        self.failed = 0

    def ingest(self, raw, source="generic"):
        try:
            event = self._normalize(raw, source)
        except IngestionError:
            self.failed += 1
            self._audit.log("ingest", "failed", payload=raw if isinstance(raw, str) else str(raw))
            raise
        self._events.append(event)
        self.received += 1
        self._audit.log("ingest", "received", payload=event.to_dict())
        return event

    def ingest_bulk(self, raw_events, source="generic"):
        return [self.ingest(item, source) for item in raw_events]

    @property
    def events(self):
        return list(self._events)

    def drain(self):
        events, self._events = self._events, []
        return events
