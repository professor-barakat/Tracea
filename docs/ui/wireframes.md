# Console wireframes (FE-01)

Low-fidelity layout of every screen in the analyst console (`apps/web`), drawn after the screens were built so the
document matches the code. Each box names the component that renders it. To see the real screens without a server,
run the console in mock mode (`pnpm --filter @tracea/web dev:mock`, see [user guide](user-guide.md#trying-it-without-a-server)).

## Shell (every page)

```
+--------------------------------------------------------------------------------------+
| TRACEA | Incidents | Approvals (3) | Response log | Audit* | Settings    analyst ▾ ⎋  |
+--------------------------------------------------------------------------------------+
| <page>                                                                               |
+--------------------------------------------------------------------------------------+
  * Audit shows for soc_manager and admin only. The Approvals count polls every 10 s.
```

## Sign in — `pages/Login.tsx`

```
            +------------------------------+
            |  TRACEA                      |
            |  Organisation [ dmevals    ] |
            |  Email      [              ] |
            |  Password   [              ] |
            |            [   Sign in   ]   |
            |  <error line>                |
            +------------------------------+
```

## Incident queue — `pages/Incidents.tsx` (`/incidents`)

```
Incidents                    [Open ▾] [Any severity ▾] [ Search #, title…   ]
+----+-------------------------+----------+------+--------------+-----------+--------+-------------+
| #  | Incident                | Severity | Risk | Status       | Techniques| Events | Last activity|
+----+-------------------------+----------+------+--------------+-----------+--------+-------------+
| 12 | Credential theft on WS5 | HIGH     | ▇▇▇ 82| investigating| T1003.001 | 143    | 2 min ago   |
| …  |                         |          |      |              |           |        |             |
+----+-------------------------+----------+------+--------------+-----------+--------+-------------+
  Refreshes every 10 s. A row opens the incident.
```

## Incident — `pages/Incident.tsx` (`/incidents/:id/*`)

```
Incident #12 · first seen … · last …
Credential theft on WORKSTATION5                         [Status ▾ → Contained] [reason…] [Save]
HIGH  investigating  Risk ▇▇▇▇ 82  confidence 90%  T1003.001 T1021.002
---------------------------------------------------------------------------------------------
Overview | Timeline | Attack graph | Time machine | Paths & blast radius | Next step | AI analysis | Response (2)
---------------------------------------------------------------------------------------------
<tab>
```

### Overview tab

```
+-- What happened -----------------+  +-- Why risk 82 ---------------------+
| first step … last step           |  | factor           weight  value     |
| rule matches (R1 … R9)           |  | asset criticality  …                |
+----------------------------------+  +------------------------------------+
+-- Entities ----------------------+  +-- Evidence and history ------------+
| host / user / process   role     |  | status changes, merges, notes      |
| UNKNOWN badge = not in inventory |  +------------------------------------+
+----------------------------------+  +-- Analyst notes ------------------+
                                      | [ add a note …          ] [Add]    |
+-- Reports ----------------------------------------------------------------+
| [Write report now]   report v1 · 10:40   [Download]                        |
+---------------------------------------------------------------------------+
```

### Timeline tab — `incident/Timeline.tsx`

```
[Host ▾ all hosts]                                      143 events
time      host         action              technique   summary
10:02:11  WORKSTATION5 process_access      T1003.001   lsass.exe opened by …   ▸ (expands raw event)
```

### Attack graph tab — `incident/Graph.tsx`

```
Depth [1 ▾]   [ ] Potential moves                              legend: host user process …
+------------------------------------------------------------------------------------------+
|   (user) ──LOGGED_ON──> (WS5) ──CONNECTS_TO──> (DC1)                                     |
|             (cytoscape canvas, pan and zoom; click a node for its details)               |
+------------------------------------------------------------------------------------------+
```

### Time machine tab — `incident/TimeMachine.tsx`

```
[▶ Play] [◀] [▶]   step 7 of 23   ━━━━━━━●━━━━━━━━━━  10:14:03
+-- graph as it stood at this step ---+  +-- what changed at this step --+
|                                     |  | new edge WS5 → DC1 (SMB)     |
+-------------------------------------+  +------------------------------+
```

### Paths & blast radius tab — `incident/Analysis.tsx`

```
[ ] What if: include potential moves the attacker has not made yet
+-- Paths to crown jewels (4) ---------+  +-- Risk --------+  +-- Blast radius ------+
| WS5 → DC1  2 hops  via T1021.002     |  | before / after |  | hosts 6  users 3 …   |
+--------------------------------------+  +----------------+  +----------------------+
```

### Next step tab — `incident/NextStep.tsx`

```
+-- Where the attacker can go next -----+  +-- What they usually do next ---------+
| DC1     likelihood ▇▇▇ 0.62  why …    |  | T1003.006 DCSync    after T1003.001  |
+---------------------------------------+  +--------------------------------------+
+-- Done ahead of the attacker --------------------------------------------------+
| proposed actions that cut the predicted path                                    |
+---------------------------------------------------------------------------------+
```

### AI analysis tab — `incident/Ai.tsx`

```
Rule-based analyst · analyze-v2 · 10:40                    [Run again]
+-- Summary ------------------------+   (each sentence cites the events it rests on)
+-- What happened (6 steps) --------+
+-- Recommended actions (3) --------+   action · target · risk · why
+-- Grounding check ----------------+   citations checked, unsupported claims dropped
```

### Response tab — `incident/Response.tsx` and `components/ActionRow.tsx`

```
+-- Response actions ---------------------------------------------------------------+
| isolate_host WS5   risk high   awaiting approval   [Approve and run] [Reject]     |
| reset_password bob risk medium succeeded           [Roll back]                    |
|   ▸ details: who proposed, approvals, execution log                              |
+-----------------------------------------------------------------------------------+
+-- Run an action (analyst and up) -------------------------------------------------+
| [action ▾] [target ▾] Reason [Why (kept in the audit log)]         [Request]      |
+-----------------------------------------------------------------------------------+
```

## Approvals and response log — `pages/Actions.tsx` (`/approvals`, `/actions`)

```
Waiting for approval                       [Status ▾]
| incident | action | target | risk | state | proposed by | [Approve and run] [Reject] |
```

## Audit log — `pages/Audit.tsx` (`/audit`, soc_manager and admin)

```
Audit log            [Verify hash chain]  intact ✓ (1,204 entries)     [Newer] [Older]
| # | Time | Actor | Action | Target | Details |
```

## Settings — `pages/Settings.tsx` (`/settings`)

```
+-- Automatic response policy (admin edits, others read) -----------------------+
| [ ] Kill switch: nothing runs automatically                                   |
| Action risk (info…critical) | Mode [automatic | needs approval | manual only]   |
+-------------------------------------------------------------------------------+
+-- Team (analyst and up) ------+  +-- Data sources and ingestion keys (admin) --+
| name  email  role             |  | source  keys (prefix, last used) [New key] [Revoke] |
+-------------------------------+  +---------------------------------------------+
```
