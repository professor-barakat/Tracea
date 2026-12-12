"""Request and response of POST /v1/analyze. The worker builds the request from TRACEA's own records."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class Entity(BaseModel):
    ref: str  # entity id as stored (uuid or "kind:value")
    type: str
    name: str
    role: str
    facts: dict[str, object] | None = None


class Event(BaseModel):
    ref: str  # normalized event id
    time: str
    host: str | None = None
    action: str
    summary: str
    techniques: list[str] = []
    role: str = "member"


class Step(BaseModel):
    step: str
    summary: str
    event_id: str | None = None


class Match(BaseModel):
    ref: str  # correlation match id
    rule_id: str
    explanation: list[Step] = []


class Factor(BaseModel):
    name: str
    contribution: float
    reason: str


class Candidate(BaseModel):
    id: str
    label: str
    facts: dict[str, object] | None = None
    evidence: list[str] = []  # event ids that tie this target to the incident


class CatalogEntry(BaseModel):
    action_type: str
    target_type: str
    description: str
    candidates: list[Candidate] = []


class ExistingAction(BaseModel):
    action_type: str
    target_id: str
    status: str


class Incident(BaseModel):
    id: str
    number: int
    title: str
    severity: str
    status: str
    risk_score: float | None = None
    techniques: list[str] = []
    tactics: list[str] = []
    first_seen: str
    last_seen: str


class AnalyzeRequest(BaseModel):
    tenant_id: str
    incident: Incident
    entities: list[Entity] = []
    events: list[Event] = Field(default_factory=list, max_length=400)
    matches: list[Match] = []
    risk_factors: list[Factor] = []
    paths: list[list[str]] = []
    blast: dict[str, int] = {}
    actions: list[ExistingAction] = []
    catalog: list[CatalogEntry] = []


class Cited(BaseModel):
    text: str
    citations: list[str] = []


class Recommendation(BaseModel):
    action_type: str
    target_id: str
    target_label: str = ""
    reason: str
    citations: list[str] = []
    urgency: Literal["now", "soon", "consider"] = "soon"


class Dropped(BaseModel):
    item: str
    why: str


class Grounding(BaseModel):
    grounded: bool
    checked: int
    dropped: list[Dropped] = []
    notes: list[str] = []


class AnalyzeResponse(BaseModel):
    provider: str
    model: str
    prompt_version: str
    latency_ms: int
    inputs_hash: str
    summary: Cited
    narrative: list[Cited]
    recommendations: list[Recommendation]
    grounding: Grounding
