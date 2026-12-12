"""
Pseudonymise an analysis request before it goes to a model outside the deployment (ADR-0005, plan §15.4).

Hostnames, account names, domains, IP addresses and e-mail addresses are replaced with stable tokens (HOST_1, USER_2,
IP_3...). The mapping stays in memory for the one request and is used to restore names in the model's answer. Ids
(uuids) are kept: they carry no meaning outside TRACEA and the grounding check needs them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .models import AnalyzeRequest

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")


@dataclass
class Redactor:
    forward: dict[str, str] = field(default_factory=dict)
    counters: dict[str, int] = field(default_factory=dict)

    def token(self, value: str, kind: str) -> str:
        key = value.lower()
        if key not in self.forward:
            self.counters[kind] = self.counters.get(kind, 0) + 1
            self.forward[key] = f"{kind}_{self.counters[kind]}"
        return self.forward[key]

    def learn(self, req: AnalyzeRequest) -> None:
        for e in req.entities:
            name = e.name
            if e.type == "asset":
                host = name.split(".")[0]
                self.token(host, "HOST")
                if "." in name:
                    self.token(name, "HOST")
            elif e.type == "identity":
                if "\\" in name:
                    dom, user = name.split("\\", 1)
                    self.token(dom, "DOMAIN")
                    self.token(user, "USER")
                self.token(name, "USER")
            elif e.type == "ip":
                self.token(name, "IP")
        for c in req.catalog:
            for cand in c.candidates:
                if c.target_type == "asset":
                    self.token(cand.label.split(".")[0], "HOST")
                elif c.target_type == "identity" and "\\" in cand.label:
                    dom, user = cand.label.split("\\", 1)
                    self.token(dom, "DOMAIN")
                    self.token(user, "USER")

    def apply(self, s: str) -> str:
        s = EMAIL.sub(lambda m: self.token(m.group(0), "EMAIL"), s)
        s = IPV4.sub(lambda m: self.token(m.group(0), "IP"), s)
        # Longest names first so "DMEVALS\\pbeesly" is replaced before "pbeesly".
        for name in sorted((k for k in self.forward if not IPV4.fullmatch(k)), key=len, reverse=True):
            s = re.sub(rf"(?i)(?<![\w]){re.escape(name)}(?![\w])", self.forward[name], s)
        return s

    def restore(self, s: str) -> str:
        back = {v: k for k, v in self.forward.items()}
        return re.sub(r"\b(?:HOST|USER|DOMAIN|IP|EMAIL)_\d+\b", lambda m: back.get(m.group(0), m.group(0)), s)


def redact_request(req: AnalyzeRequest) -> tuple[AnalyzeRequest, Redactor]:
    r = Redactor()
    r.learn(req)
    data = req.model_dump()

    def walk(o: object, key: str = "") -> object:
        if isinstance(o, dict):
            return {k: walk(v, k) for k, v in o.items()}
        if isinstance(o, list):
            return [walk(v, key) for v in o]
        # Ids stay; everything readable is pseudonymised.
        if isinstance(o, str) and key not in {"ref", "id", "event_id", "tenant_id", "target_id"}:
            return r.apply(o)
        return o

    return AnalyzeRequest.model_validate(walk(data)), r
