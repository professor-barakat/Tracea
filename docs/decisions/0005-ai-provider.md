# ADR-0005: AI provider and deployment (OPEN-08)

- Status: Proposed (to be finished in the AI phase, which runs last by team decision on 12 Dec 2026)
- Owner: AI

## Context
No team member has an NVIDIA GPU (confirmed 12 Dec 2026). A local 7-8B model on CPU takes minutes per incident analysis. Incident evidence contains usernames, hostnames and command lines, so sending it outside needs redaction (§15.4).

## Options
| Option | Privacy | Cost | Latency | Quality |
|---|---|---|---|---|
| Ollama, local, small model (e.g. 3-8B) on CPU | Best: nothing leaves | Free | Slow on CPU (minutes) | Fair |
| Hosted API (OpenAI-compatible or Anthropic) | Needs redaction | Pay per token | Seconds | Good |
| Free-tier hosted (OpenAI-compatible endpoints) | Needs redaction | Free with limits | Seconds | Varies |

## Decision (proposed)
The AI service talks to a provider interface with three adapters: `ollama`, `openai_compatible`, `anthropic`, plus a deterministic `rules` fallback that writes evidence-only summaries when no model is reachable. The provider is chosen by `AI_PROVIDER` in `.env`. Redaction runs before any non-local provider. Final choice and model name are made when the AI phase starts.
