# Autonomous Security Operations Center (SOC)

An autonomous SOAR (Security Orchestration, Automation and Response) platform written in pure
Python (standard library only). It ingests structured security events, correlates them into
incidents with rules, triages alerts with enrichment and severity scoring, runs safe response
playbooks (log-only, approval-gated), manages incidents in SQLite, and exposes a web dashboard
via `http.server`.

This is a defensive security-education project that teaches how enterprise SOAR platforms
(Splunk SOAR, Cortex XSOAR, ServiceNow Security Operations) automate incident response:
event normalization, correlation, playbooks, threat scoring, and human-in-the-loop approval.

## Features

- **Log ingestion pipeline** - structured JSON events from any source, normalized into a
  consistent schema (timestamp, source, severity, artifact, description, fields) with alias
  mapping (`ts`, `src_ip`, `event_source`, ...), audit logging, and error handling for bad payloads.
- **Correlation engine** - rule-based, time-windowed correlation:
  - `brute_force`: 5+ failed logins for one account within 5 minutes
  - `account_compromise`: 3+ failed logins followed by a successful login within 10 minutes
  - `outbound_beaconing`: 5+ outbound connections from a host to the same destination
- **Alert triage automation** - automatic enrichment (geolocation, threat-intel reputation,
  asset registry) and CVSS-style severity scoring from rule base, asset value, reputation,
  event count and window speed. Critical assets escalate automatically.
- **Autonomous response module** - playbook engine with YAML-like step definitions. All actions
  are **log-only simulations**; destructive actions (quarantine, blocklist) are gated behind
  analyst approval and otherwise emitted as suggestions. Nothing is ever executed on real systems.
- **Case / incident store** - SQLite-backed incidents with timeline, ownership, status lifecycle
  (`open -> in_progress -> resolved -> closed`) and attached raw events.
- **Web dashboard** - stdlib `http.server` with HTML overview and JSON APIs
  (`/api/alerts`, `/api/cases`, `/api/events`, `/api/audit`).
- **Audit logging** - every ingest, correlation, action and case event is recorded with actor,
  action, payload and justification.

## Install

Requires Python 3.10+ and `pytest` for tests (no runtime dependencies).

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows
pip install -e .[test]
```

Or simply run from the source tree - `soc` is importable as-is.

## Usage

```bash
# Run the test suite
python -m pytest

# Demo: feed an attack stream and watch incidents be created
python -m soc.demo

# Web dashboard (default http://127.0.0.1:8080)
python -m soc.dashboard --port 8080
```

### Programmatic use

```python
from soc.soc import SOC

soc = SOC()
soc.process_event({
    "timestamp": "2026-08-01T09:00:00Z",
    "source": "auth-proxy",
    "severity": "low",
    "artifact": "alice",
    "description": "login failed",
    "fields": {"action": "login_failed", "account": "alice", "ip": "203.0.113.66"},
})
# ... more failed logins ...
for incident in soc.correlation.alerts:
    print(incident.to_dict())
soc.close()
```

## Project layout

```
soc/
  ingestion.py   log ingestion + normalization (Event, LogIngestPipeline)
  correlation.py rule engine (Rule, CorrelationEngine, default rules)
  triage.py      enrichment (TriageEnricher) + severity scoring (SeverityScorer)
  response.py    log-only action runner with approval gating (ActionRunner)
  playbooks.py   playbook definitions + PlaybookEngine
  cases.py       SQLite incident store (CaseStore)
  dashboard.py   stdlib http.server dashboard
  audit.py       audit logging
  soc.py         SOC facade that wires the pipeline together
  demo.py        demo attack-stream script
tests/           pytest suite (38 tests)
```

## Safety and scope

This project is **defensive and log-only by design**. The response module never blocks traffic,
isolates hosts, or modifies any system: every action is either a recorded simulation or a
suggestion awaiting analyst approval. Use it on your own systems or in a lab only.

## Limitations (as in real SOAR platforms)

- Correlation rules need tuning for your environment (thresholds, windows, noise).
- Automation handles common scenarios; novel attack patterns need human analysis.
- External integrations (email, ticketing, firewalls) are out of scope here - the interfaces
  (`ActionRunner`, `EnrichmentSource`) are designed so they can be extended.
