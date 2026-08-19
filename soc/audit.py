import json
from datetime import datetime, timezone


class AuditLog:
    def __init__(self, sink=None):
        self._sink = sink if sink is not None else []

    def log(self, actor, action, payload=None, justification=None):
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "action": action,
            "payload": payload,
            "justification": justification,
        }
        if isinstance(self._sink, list):
            self._sink.append(entry)
        else:
            self._sink.write(json.dumps(entry) + "\n")
        return entry

    @property
    def entries(self):
        if isinstance(self._sink, list):
            return list(self._sink)
        return []
