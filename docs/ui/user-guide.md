# TRACEA console user guide (FE-12)

This guide is for the SOC analysts, SOC managers and admins who use the TRACEA console in a browser. It explains
how to sign in, work an incident from first alert to closure, and use the response and reporting tools. The layout
of each screen is in [wireframes.md](wireframes.md).

## Roles

| Role        | Can do                                                                                     |
| ----------- | ------------------------------------------------------------------------------------------ |
| viewer      | Read incidents, graphs, AI analysis and reports.                                           |
| analyst     | Everything a viewer can, plus change incident status, add notes, merge and split incidents, request and approve medium or high response actions, write reports. |
| soc_manager | Everything an analyst can, plus approve critical actions and read the audit log.           |
| admin       | Everything, plus the automatic response policy, users, data sources and ingestion keys.    |

The API checks every permission again, so a hidden button is a convenience, not the protection.

## Signing in

Open the console, enter your organisation (for example `dmevals`), your email and your password. Closing the tab
signs you out; reloading the page keeps you signed in. On a fresh install the demo users are
`admin`, `soc.manager`, `analyst` and `viewer` `@dmevals.local`, with the password set as `SEED_PASSWORD` in `.env`
(or the one printed by `docker compose logs demo`). If your session ends, the console returns you to this page.

## The incident queue

**Incidents** lists the open incidents, newest activity first, and refreshes every 10 seconds. Use the filters at the
top to show a status (or every status), one severity, or to search by number or title. The **Risk** column is the
0 to 100 score explained on each incident's Overview tab. Click a row to open the incident.

## Working an incident

The header shows the incident number, title, severity, status, risk, confidence and the ATT&CK techniques seen. The
status control on the right moves the incident on: new → triaged → investigating → contained → resolved → closed, with false positive as the other way out and a reopen back to investigating.
Marking it resolved, false positive or closed asks for a reason, which goes into the history and the audit log.

The tabs, in the order an analyst usually reads them:

1. **Overview**: what happened in short, why the risk score is what it is (each factor and its weight), the hosts,
   users and processes involved (an UNKNOWN badge means the entity is not in the asset or identity inventory), the
   evidence and history, your team's notes, and the PDF reports.
2. **Timeline**: every event in the incident in time order, with its technique. Pick a host to narrow it down and
   click an event to see the raw record.
3. **Attack graph**: hosts, users and processes as a graph. Raise the depth to see more of the surroundings, and turn
   on potential moves to see where the attacker could go but has not gone yet.
4. **Time machine**: the attack replayed step by step. Press play or step forward and back; the graph shows what the
   attacker had reached at that moment and the side panel shows what changed.
5. **Paths & blast radius**: the routes from the compromised hosts to the crown-jewel assets, the risk, and how far
   the attacker can reach. The what-if box adds moves the attacker has not made yet.
6. **Next step**: where the attacker is most likely to go next and what attackers usually do after these
   techniques, with the response actions that would get there first.
7. **AI analysis**: a summary, the story step by step and recommended actions. Every sentence cites the events it
   rests on, and the grounding check drops any claim that the events do not support. Analysts can run it again.
8. **Response**: the actions proposed or taken for this incident (see below), and a form to request a new one.

### Merging and splitting incidents

When two incidents are the same attack, or one incident mixes two, an analyst can merge or split them through the
API (`POST /v1/incidents/:id/merge` and `/split`, described in the operations runbook §16). Both keep the history and
the audit trail, and the graph and risk are recomputed.

## Response actions

Each action has a risk level. The **automatic response policy** in Settings decides, per level, whether actions of
that level run on their own, need approval, or are manual only. The kill switch stops everything from running
automatically at once.

- **Approvals** lists the actions waiting for a person; the number in the menu is how many. Analysts can approve
  medium and high actions; critical ones need a SOC manager. **Approve and run** runs it straight away; **Reject**
  asks for a reason.
- A finished action can be **rolled back** where the action supports it, and a failed one can be retried.
- **Response log** lists every action in every state across all incidents.
- To ask for an action yourself, open the incident's Response tab, choose the action and the target, give a reason
  and press **Request**. It then follows the policy like any other action.

## Reports

On an incident's Overview tab, **Write report now** produces a PDF with the summary, timeline, graph, risk and
actions taken; **Download** saves it. A report is also written automatically when an incident is marked resolved, false positive or closed.

## Audit log (SOC manager and admin)

Every sign-in, status change, approval, action and settings change is recorded with who did it and when. The
entries are chained by hash, so **Verify hash chain** proves nothing was changed or removed afterwards. Use
**Older** and **Newer** to page through it.

## Settings

- **Automatic response policy**: everyone can read it; only admins change it.
- **Team**: the users in your organisation and their roles.
- **Data sources and ingestion keys** (admin): one key per collector. A new key is shown once, so copy it at once.
  Revoking a key stops collectors that use it immediately.

## Trying it without a server

The console has a mock mode for demos and UI work: it runs with no API and no database, answering from a recording
of a real APT29 day 1 run.

```
pnpm --filter @tracea/web dev:mock
```

Open http://localhost:5173 and sign in with any organisation, email and password; you are the demo analyst. Every
screen works for the recorded incidents. Changes such as approving an action answer "This is a read-only demo".

To record again after the API changes, run the AI service with the rules provider, then:

```
AI_SERVICE_URL=http://127.0.0.1:8000 pnpm --filter @tracea/api record:mock
```

The recorder seeds a fresh tenant, ingests the dataset, runs the worker and saves every response the console asks
for to `apps/web/src/mock/recorded.json`. It leaves that extra tenant in the database it ran against.
