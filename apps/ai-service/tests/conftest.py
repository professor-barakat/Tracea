import pytest

from tracea_ai.models import AnalyzeRequest


@pytest.fixture
def req() -> AnalyzeRequest:
    return AnalyzeRequest.model_validate(
        {
            "tenant_id": "t1",
            "incident": {
                "id": "inc-1",
                "number": 1,
                "title": "Malicious file opened by DMEVALS\\pbeesly on SCRANTON",
                "severity": "critical",
                "status": "open",
                "risk_score": 70,
                "techniques": ["T1204.002", "T1003.001", "T1021.002"],
                "tactics": ["execution", "credential-access"],
                "first_seen": "2020-05-02T02:55:00Z",
                "last_seen": "2020-05-02T03:30:00Z",
            },
            "entities": [
                {"ref": "a1", "type": "asset", "name": "SCRANTON.dmevals.local", "role": "host"},
                {"ref": "u1", "type": "identity", "name": "DMEVALS\\pbeesly", "role": "actor"},
                {"ref": "ip1", "type": "ip", "name": "192.168.0.4", "role": "destination"},
            ],
            "events": [
                {"ref": "e1", "time": "2020-05-02T02:55:56Z", "host": "SCRANTON", "action": "process_start",
                 "summary": "pbeesly opened cod.3aka3.scr", "techniques": ["T1204.002"], "role": "trigger"},
                {"ref": "e2", "time": "2020-05-02T03:10:00Z", "host": "SCRANTON", "action": "process_access",
                 "summary": "rcs.3aka3.doc read lsass.exe memory", "techniques": ["T1003.001"], "role": "trigger"},
                {"ref": "e3", "time": "2020-05-02T03:20:00Z", "host": "SCRANTON", "action": "process_start",
                 "summary": "psexec -p hunter2 \\\\NASHUA cmd ‮txt.exe", "role": "member"},
            ],
            "matches": [
                {"ref": "m1", "rule_id": "R2", "explanation": [
                    {"step": "execution", "summary": "User opened a disguised screensaver", "event_id": "e1"},
                    {"step": "credential-access", "summary": "LSASS memory was read", "event_id": "e2"},
                ]},
            ],
            "risk_factors": [{"name": "crown_jewel", "contribution": 20, "reason": "a domain admin was used"}],
            "actions": [{"action_type": "collect_triage", "target_id": "a1", "status": "succeeded"}],
            "catalog": [
                {"action_type": "collect_triage", "target_type": "asset", "description": "triage",
                 "candidates": [{"id": "a1", "label": "SCRANTON", "evidence": ["e1"]}]},
                {"action_type": "isolate_host", "target_type": "asset", "description": "isolate",
                 "candidates": [{"id": "a1", "label": "SCRANTON", "evidence": ["e1", "e2"]}]},
                {"action_type": "reset_password", "target_type": "identity", "description": "reset",
                 "candidates": [{"id": "u1", "label": "DMEVALS\\pbeesly", "facts": {"privileged": False}, "evidence": ["e1"]}]},
                {"action_type": "revoke_sessions", "target_type": "identity", "description": "revoke",
                 "candidates": [{"id": "u1", "label": "DMEVALS\\pbeesly", "evidence": ["e1"]}]},
            ],
        }
    )
