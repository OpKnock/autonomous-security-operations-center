from .audit import AuditLog
from .cases import CaseStore
from .correlation import CorrelationEngine, default_rules
from .ingestion import LogIngestPipeline
from .playbooks import PlaybookEngine
from .response import ActionRunner
from .triage import SeverityScorer, TriageEnricher


class SOC:
    def __init__(self, rules=None, case_store=None, audit_log=None, approval_required=True):
        self.audit = audit_log if audit_log is not None else AuditLog()
        self.pipeline = LogIngestPipeline(audit_log=self.audit)
        self.correlation = CorrelationEngine(rules=rules if rules is not None else default_rules(), audit_log=self.audit)
        self.triage = TriageEnricher()
        self.scorer = SeverityScorer()
        self.runner = ActionRunner(audit_log=self.audit, approval_required=approval_required)
        self.playbooks = PlaybookEngine(runner=self.runner)
        if isinstance(case_store, CaseStore):
            self.cases = case_store
        elif case_store is None:
            self.cases = CaseStore()
        else:
            self.cases = CaseStore(case_store)

    def process_event(self, raw, source="generic"):
        event = self.pipeline.ingest(raw, source)
        alerts = self.correlation.feed(event)
        incidents = [self.handle_alert(alert) for alert in alerts]
        return event, alerts, incidents

    def handle_alert(self, alert, approved=None):
        enrichment = self.triage.enrich(alert)
        score = self.scorer.score(alert, enrichment)
        case_id = self.cases.create_case(alert, score=score["score"])
        actions = self.playbooks.execute(alert.rule, case_id, approved=approved)
        self.audit.log(
            "autonomous_response",
            "case_created",
            payload={"case_id": case_id, "rule": alert.rule},
            justification=f"severity score {score['score']} ({score['severity']})",
        )
        return {
            "case_id": case_id,
            "alert": alert.to_dict(),
            "score": score,
            "actions": actions,
        }

    def close(self):
        self.cases.close()
