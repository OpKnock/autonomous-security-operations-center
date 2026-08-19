from .response import ActionRunner


DEFAULT_PLAYBOOKS = {
    "brute_force": {
        "description": "Respond to a brute-force login attack",
        "steps": [
            {"action": "rate_limit_trigger", "note": "throttle authentication for the account"},
            {"action": "collect_forensics", "note": "gather authentication logs"},
            {"action": "notify", "note": "alert on-call analyst"},
        ],
    },
    "account_compromise": {
        "description": "Respond to a compromised account",
        "steps": [
            {"action": "blocklist_suggestion", "note": "block attacker IP at the perimeter"},
            {"action": "quarantine_suggestion", "note": "isolate the host of the compromised account"},
            {"action": "notify", "note": "page the incident responder"},
        ],
    },
    "outbound_beaconing": {
        "description": "Respond to outbound beaconing traffic",
        "steps": [
            {"action": "quarantine_suggestion", "note": "isolate the beaconing host"},
            {"action": "blocklist_suggestion", "note": "block the destination"},
            {"action": "collect_forensics", "note": "capture network flows"},
        ],
    },
}


class PlaybookEngine:
    def __init__(self, runner=None, playbooks=None, auto_approve=False):
        self.runner = runner if runner is not None else ActionRunner()
        self.playbooks = dict(playbooks if playbooks is not None else DEFAULT_PLAYBOOKS)
        self.auto_approve = auto_approve
        self.results = []

    def execute(self, alert_rule, incident, approved=None):
        playbook = self.playbooks.get(alert_rule)
        if playbook is None:
            return []
        approvals = {}
        if approved is not None:
            approvals.update(approved)
        results = []
        for step in playbook["steps"]:
            name = step["action"]
            ok = self.auto_approve or approvals.get(name, False)
            result = self.runner.run(name, incident, approved=ok, justification=step.get("note"))
            results.append(result)
        self.results.extend(results)
        return results
