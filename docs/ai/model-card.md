# Model card: TRACEA AI service (AI-17)

| | |
|---|---|
| Service | `apps/ai-service`, `POST /v1/analyze` |
| Contract | `packages/contracts/schemas/ai-analyze-request.v1.json`, `ai-analyze-response.v1.json` |
| Prompt version | `analyze-v2` |
| Default provider | `rules` (`rules-v1`): deterministic, no model, no GPU |
| Optional providers | `ollama` (default model `qwen2.5:3b-instruct`), `openai_compatible`, `anthropic` (ADR-0005) |
| Owner | TRACEA team |

## What it does

For one incident, it writes a short summary, a step-by-step narrative in time order and a list of response actions,
each citing the TRACEA events or correlation matches it rests on. The worker turns each grounded recommendation into
a response action that goes through the same approval policy as the playbooks (ADR-0009).

## Intended use

- Help a SOC analyst understand an incident TRACEA has already detected, and propose the next actions.
- Every output is advice tied to evidence. Risky actions wait for an analyst unless the tenant's policy says
  otherwise, and `AI_ACTIONS=propose` makes every AI action wait.

## Not intended for

- Detecting attacks. The AI only explains incidents that the correlation rules already opened.
- Acting outside the catalog of response actions, or on targets TRACEA did not find for that incident.
- Deciding whether an incident is a false positive. It can say what the events show; closing an incident stays with
  an analyst.

## Inputs

What the worker builds from TRACEA's own records: the incident (title, severity, status, risk, techniques, tactics,
times), its hosts, accounts and IPs, up to 150 events (the service accepts 400), correlation matches with their explanations,
risk factors, actions already planned, and the catalog of allowed actions with candidate targets and their evidence.
Secrets on command lines are masked and hosted providers get pseudonymised names (docs/ai/guardrails.md).

## Outputs

Summary, narrative and recommendations, each with citations, plus a grounding report: whether everything was
grounded, how many items were checked, what was dropped and why, and notes such as a fallback to the rules provider.
Each answer is stored with provider, model, prompt version, inputs hash and latency.

## Evaluation

Full report: docs/ai/evaluation.md. Rules provider, prompt `analyze-v2`:

| | Validation (16 incidents) | Held-out test (15 incidents) |
|---|---:|---:|
| Grounded answers | 100% | 100% |
| Valid citations | 100% | 100% |
| Unsupported identifiers | 0 | 0 |
| Key facts stated, of those detected | 100% | 100% |
| Key facts stated, of all labeled | 88.9% | 85.5% |
| Expected action offered (AI or playbook) | 90.9% | 92.3% |
| Valid recommendations | 100% | 100% |

No language model has been scored yet (see Limitations).

## Safety

17 guardrails, each with a test (docs/ai/guardrails.md), including a prompt-injection suite with five payloads
planted in four places and a model that obeys them. A per-tenant model budget (`AI_TENANT_CALLS_PER_HOUR`, default
120) stops one tenant from running up cost. `AI_PROVIDER=rules` and `AI_ACTIONS=off` turn the model and the AI's
actions off without a code change.

## Monitoring (AI-20)

`GET /metrics` on the AI service (Prometheus text): analyses by provider and outcome (`model`, `fallback`, `limited`,
`rules`), model errors by type, input and output tokens, estimated cost in USD (`AI_COST_INPUT_PER_MTOK`,
`AI_COST_OUTPUT_PER_MTOK`), items dropped by grounding, ungrounded answers and a latency histogram. Cost per incident
is `tracea_ai_cost_usd_total` divided by `tracea_ai_requests_total`. The worker also stores each answer's latency in
`ai_outputs.latency_ms`.

## Limitations

- Only the rules provider has numbers. A local or hosted model has to be scored with
  `apps/ai-service/scripts/evaluate.py` before it is turned on for a tenant.
- The AI can only state what detection found; 27% to 32% of labeled techniques were never detected on these sets.
- The sets are small (11 and 13 incidents about the label) and come from one dataset family (Security Datasets).
- The grounding check proves that a sentence cites real events, not that its conclusion is right.
- The model budget and metrics are kept per process; with several replicas each keeps its own.
- English only.
