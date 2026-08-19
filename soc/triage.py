from dataclasses import dataclass, field
from datetime import datetime

BASE_WEIGHTS = {
    "rule_base": 0.30,
    "asset_value": 0.25,
    "reputation": 0.20,
    "event_count": 0.15,
    "window_speed": 0.10,
}

RULE_BASE_SCORE = {
    "brute_force": 5.0,
    "account_compromise": 8.0,
    "outbound_beaconing": 8.5,
    "default": 4.0,
}

SEVERITY_LABELS = (("low", 3.0), ("medium", 6.0), ("high", 8.0), ("critical", 10.0))


def severity_label(score):
    for label, upper in SEVERITY_LABELS:
        if score < upper:
            return label
    return "critical"


def _clamp(value, low=0.0, high=10.0):
    return max(low, min(high, value))


@dataclass
class EnrichmentSource:
    name: str
    lookup: callable


def default_enrichment_sources():
    return [
        EnrichmentSource("geolocation", lambda kind, value: {"country": "unknown", "is_private": value.startswith("10.") or value.startswith("192.168.") or value == "127.0.0.1"}),
        EnrichmentSource(
            "threat_intel",
            lambda kind, value: {
                "reputation": 0.0,
                "sinkhole": value in ("185.100.87.41", "185.100.86.100"),
                "known_bad": value in ("203.0.113.66", "198.51.100.23"),
            },
        ),
        EnrichmentSource(
            "asset_registry",
            lambda kind, value: {
                "asset_value": 5.0,
                "is_critical_asset": kind == "host" and value in ("payments-db-01", "auth-prod-01"),
            },
        ),
    ]


class TriageEnricher:
    def __init__(self, sources=None):
        self.sources = list(sources if sources is not None else default_enrichment_sources())

    def enrich(self, alert, events=None):
        events = list(events if events is not None else alert.events)
        findings = {}
        indicators = {}
        for event in events:
            if event.ip and event.ip not in indicators:
                indicators[event.ip] = "ip"
            if event.host and event.host not in indicators:
                indicators[event.host] = "host"
            if event.account and event.account not in indicators:
                indicators[event.account] = "account"
        for value, kind in indicators.items():
            findings[f"{kind}:{value}"] = {
                source.name: source.lookup(kind, value) for source in self.sources
            }
        return {
            "indicators": list(indicators.items()),
            "findings": findings,
        }


class SeverityScorer:
    def __init__(self, weights=None):
        total = weights if weights is not None else dict(BASE_WEIGHTS)
        self.weights = {k: v / sum(total.values()) for k, v in total.items()}

    def score(self, alert, enrichment=None):
        enrichment = enrichment or {}
        asset_value = 5.0
        reputation = 0.0
        critical_asset = False
        for kind, data in enrichment.get("findings", {}).items():
            registry = data.get("asset_registry", {})
            asset_value = max(asset_value, float(registry.get("asset_value", 0.0)))
            if registry.get("is_critical_asset"):
                critical_asset = True
            intel = data.get("threat_intel", {})
            reputation = min(1.0, max(reputation, float(intel.get("reputation", 0.0))))

        rule_base = RULE_BASE_SCORE.get(alert.rule, RULE_BASE_SCORE["default"])
        event_count = len(alert.events)
        count_factor = _clamp(event_count / 10.0, 0.0, 1.0)
        window_speed = 0.0
        if len(alert.events) >= 2:
            events = sorted(alert.events, key=lambda e: e.timestamp)
            try:
                first = datetime.fromisoformat(events[0].timestamp.replace("Z", "+00:00"))
                last = datetime.fromisoformat(events[-1].timestamp.replace("Z", "+00:00"))
                seconds = (last - first).total_seconds()
                if seconds > 0:
                    window_speed = _clamp(120.0 / seconds, 0.0, 1.0)
            except (ValueError, TypeError):
                window_speed = 0.5

        score = (
            rule_base * self.weights["rule_base"]
            + (asset_value / 10.0) * 10.0 * self.weights["asset_value"]
            + reputation * 10.0 * self.weights["reputation"]
            + count_factor * 10.0 * self.weights["event_count"]
            + window_speed * 10.0 * self.weights["window_speed"]
        )
        if critical_asset:
            score = max(score, 9.0)
        return {
            "score": round(_clamp(score), 2),
            "severity": severity_label(score),
            "factors": {
                "rule_base": rule_base,
                "asset_value": asset_value,
                "reputation": reputation,
                "event_count": event_count,
                "window_speed": round(window_speed, 2),
            },
        }
