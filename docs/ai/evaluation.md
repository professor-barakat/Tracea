# AI evaluation report (AI-04, AI-10, AI-16, AI-17, AI-21)

**Result.** On both the validation set and the held-out test set, every answer of the default provider was grounded,
every citation pointed to a real event, no answer named an identifier that was not in the incident, and every key fact
that TRACEA detected was stated. What the AI misses is what detection missed before it: 27% to 32% of the labeled
techniques never reach the AI because no rule mapped them.

## How the set is built

`pnpm --filter @tracea/worker ai:eval-set` runs every labeled attack of a split through the real worker stages, in a
fresh tenant against the database, and keeps the analysis request the AI stage sends for each incident
(`datasets/ai-eval/<split>/<recording>.json`). Next to the requests is an answer key taken from the dataset label,
never from TRACEA's own output:

- **techniques:** the labeled ATT&CK techniques;
- **tactic:** the labeled category, written as a tactic;
- **actions:** the response actions an analyst expects for that category (`EXPECTED_ACTIONS` in
  `apps/worker/scripts/ai-eval-set.ts`).

Each request also says whether its incident is about the labeled attack (it shares a technique or the tactic with the
label). Key facts and expected actions are scored only on those.

`python apps/ai-service/scripts/evaluate.py` then scores whichever provider the environment selects (`AI_PROVIDER`,
`AI_MODEL`, `AI_BASE_URL`, `AI_API_KEY`). Its checks do not reuse the service's grounding code:

| Check | What it counts |
|-------|----------------|
| Grounded | answers the service marked as fully grounded |
| Fallback | answers where the configured model failed and the rules provider answered |
| Dropped items | sentences and recommendations removed by the grounding check |
| Citations valid | cited ids that exist in the request |
| Unsupported identifiers (hallucination check) | ATT&CK ids, `DOMAIN\account` names, IPv4 addresses and `Risk N/100` values in the text that the request does not contain |
| Key facts | labeled technique named; labeled tactic named; every host and account of the incident named in the summary |
| Key facts of known | the same, counting only facts TRACEA detected and handed to the AI |
| Expected action | an action of an expected kind is recommended by the AI or already planned by the playbooks |
| Expected action added by AI | the same, counting only the AI's own recommendations |
| Valid actions | recommendations that are a catalog action against one of its candidates |

## Results (rules provider, prompt `analyze-v2`)

| Metric | Validation | Test (held out, run once) |
|--------|-----------:|--------------------------:|
| Recordings / incidents / about the label | 18 / 16 / 11 | 17 / 15 / 13 |
| Grounded | 100% | 100% |
| Fallback | 0% | 0% |
| Dropped items | 0 | 0 |
| Citations valid | 100% | 100% |
| Unsupported identifiers | 0 | 0 |
| Key facts, all | 88.9% | 85.5% |
| — hosts and accounts | 100% | 100% |
| — tactic | 81.8% | 80.0% |
| — technique | 72.7% | 68.2% |
| Key facts of known | 100% | 100% |
| Expected action (AI or playbook) | 90.9% | 92.3% |
| Expected action added by AI | 45.5% | 38.5% |
| Valid actions | 100% | 100% |
| Recommendations per incident | 0.9 | 1.3 |
| Latency p50 / p95 | 0.2 / 0.3 ms | 0.2 / 1.2 ms |

Raw numbers: `docs/ai/evaluation-results.json` and `docs/ai/evaluation-results-test.json`.

**Every missed key fact on the test set was never detected.** T1098 and T1136.002 on APT29 day 2, T1562.004, T1218.005
and T1055 on three atomic recordings, and lateral movement on two remote-execution recordings that TRACEA files under
execution. None of them is in the request, so no provider could state them. They are detection gaps for the mapping
and rules (docs/soc/grouping-evaluation.md), not AI gaps.

**The one missed action on the test set** (SDWIN-201018225619, credential access) is an incident on WORKSTATION5 with
no account identified. Resetting a password needs an account, so TRACEA offered host isolation and process kill
instead, which the answer key for credential access does not list.

**"Added by AI" is low by design.** The playbooks already plan most expected actions before the AI runs, and the AI
never proposes an action that is already planned. On the test set the AI added an expected action on 5 of 13
incidents and the playbooks covered 7 more.

## What changed during tuning (validation only)

The first validation run found three problems, all fixed before the held-out run:

1. **Ungrounded rules answers (81% grounded).** The rules provider proposed triage or isolation for hosts and
   accounts that no event tied to the incident, so the grounding check had to drop them. It now proposes nothing for
   a target without evidence.
2. **Accounts without evidence.** The worker tied hosts to events but not accounts, so a real account like
   `THESHIRE\pgustavo` could not be acted on. Accounts are now tied to the events that name them.
3. **A host shown as an id.** A host seen only as the far end of a logon was labeled with its internal id. It is now
   labeled "unnamed host" with a short id.

One wording change came from the key-fact check: the rules summary now names every attack stage, not only the
furthest one (tactic coverage on validation went from 72.7% to 81.8%).

After that the test split was built and scored once with `--split test --final`. Nothing was tuned after it.

## Limitations

- **Only the rules provider was scored.** No GPU or hosted model key was available while building this report, so
  no language model has numbers yet. The harness is ready: `AI_PROVIDER=ollama AI_BASE_URL=http://localhost:11434
  python apps/ai-service/scripts/evaluate.py` scores a local model on the same set, and the guardrail tests already
  cover what an obedient or broken model could return (docs/ai/guardrails.md).
- **Small sets.** 11 and 13 incidents about the label. One incident moves a rate by 8 to 9 points.
- **Key facts are checked by string match.** A model that says "credential theft" instead of naming T1003 scores a
  miss. For the rules provider this does not matter, since it copies ids.
- **The answer key for actions is a team judgment per category**, not an analyst's choice per incident.
- **The hallucination check sees identifiers only.** It cannot tell whether a sentence draws a wrong conclusion from
  real events. That needs an analyst's review during the pilot (AI-19).
- **The held-out run uses the same Security Datasets family as the training data.** Results on a customer network
  can differ.
