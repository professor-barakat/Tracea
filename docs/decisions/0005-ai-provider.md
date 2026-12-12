# ADR-0005: AI provider and deployment (OPEN-08)

- Status: Accepted (12 Dec 2026; the provider for the final demo is still the team's choice, see below)
- Owner: AI

## Context
No team member has an NVIDIA GPU (confirmed 12 Dec 2026). A local 7-8B model on CPU takes minutes per incident analysis. Incident evidence contains usernames, hostnames and command lines, so sending it outside needs redaction (§15.4).

## Options
| Option | Privacy | Cost | Latency | Quality |
|---|---|---|---|---|
| Ollama, local, small model (e.g. 3-8B) on CPU | Best: nothing leaves | Free | Slow on CPU (minutes) | Fair |
| Hosted API (OpenAI-compatible or Anthropic) | Needs redaction | Pay per token | Seconds | Good |
| Free-tier hosted (OpenAI-compatible endpoints) | Needs redaction | Free with limits | Seconds | Varies |

## Decision
`apps/ai-service` (Python, FastAPI) exposes `POST /v1/analyze`. The worker calls it after an incident's playbooks have run.
It answers with a summary, a step-by-step story and recommended response actions, each citing the event or match ids it
rests on.

- **Providers** (`AI_PROVIDER`): `rules` (default; deterministic, no GPU, no outside service), `ollama` (local model,
  default `qwen2.5:3b-instruct`, small enough for a CPU), `openai_compatible`, `anthropic`. `AI_MODEL`, `AI_BASE_URL`,
  `AI_API_KEY`, `AI_TIMEOUT_S` configure them. A model answer that cannot be parsed, or cites nothing from the incident,
  falls back to `rules`; the grounding report says so.
- **Redaction** (§15.4): before a hosted provider, hostnames, accounts, domains, IP and e-mail addresses become stable
  tokens (`HOST_1`, `USER_2`…), restored in the answer. Secrets on command lines (`-p`, `password=`…) are removed for
  every provider, and direction-control characters are shown as tags, never passed raw. `AI_REDACT` overrides.
- **Prompt injection**: event text is fenced as data and the model is told never to follow it. The defence that matters
  is structural: the model can only pick an action from TRACEA's catalog against a target TRACEA already tied to the
  incident, and every claim must cite an id that was in the request. The grounding check (`grounding.py`) drops anything
  else and reports it; the label shown for a target always comes from TRACEA, never from the model.
- **Acting on it** (`AI_ACTIONS`, worker): `auto` (default) sends each grounded recommendation through the same approval
  policy as the playbooks (ADR-0009): low and medium-risk actions run at once, high/critical and crown-jewel targets wait
  for an analyst, the kill switch stops everything. `propose` makes every AI action wait; `off` stores the analysis only.
  An AI recommendation that a playbook already planned is not created twice (same idempotency key).
- **Storage**: `ai_outputs` keeps summary, narrative and recommendations with provider, model, prompt version, inputs
  hash, citations and the grounding report. The worker skips a new call when the inputs hash is unchanged; an analyst can
  force one (`POST /v1/incidents/:id/ai/analyze`).

## Consequences
- The system is fully automatic with no model at all, so the demo never depends on a GPU or an API key.
- With Ollama on a CPU an analysis takes tens of seconds to minutes; the outbox lease for AI rows is 10 minutes.
- Choosing a hosted provider for the demo is the team's decision (cost, and the university's view on sending even
  pseudonymised lab data outside).
