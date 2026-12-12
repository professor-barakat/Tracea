import type { NormalizedEvent } from '@tracea/contracts';
import { audit, incidentDraft, insertAction, withTenant, type Prisma } from '@tracea/db';
import {
  ACTIONS,
  buildResponseContext,
  decideMode,
  openAction,
  policyFor,
  run,
  sha256,
  SimulatedExecutor,
  summarizeEvent,
  type ActionTarget,
  type ActionType,
  type ProposedAction,
  type ResponseContext,
  type ResponseExecutor,
} from '@tracea/domain';
import type { WorkerDeps } from '../deps.js';

/**
 * AI stage (AI-01..AI-06). Builds an analysis request from TRACEA's own records, sends it to the AI service, stores
 * the grounded answer, and turns each grounded recommendation into a response action that goes through the same
 * approval policy as the playbooks:
 *   AI_ACTIONS=auto    → the policy decides (low/medium run at once, risky ones wait for an analyst)
 *   AI_ACTIONS=propose → every AI action waits for an analyst
 *   AI_ACTIONS=off     → analysis only
 * The AI can only pick an action from the catalog against a target TRACEA already found for this incident.
 */

export type AiMode = 'auto' | 'propose' | 'off';

export interface AnalyzeRequest {
  tenant_id: string;
  incident: {
    id: string;
    number: number;
    title: string;
    severity: string;
    status: string;
    risk_score: number | null;
    techniques: string[];
    tactics: string[];
    first_seen: string;
    last_seen: string;
  };
  entities: { ref: string; type: string; name: string; role: string; facts?: Record<string, unknown> }[];
  events: {
    ref: string;
    time: string;
    host: string | null;
    action: string;
    summary: string;
    techniques: string[];
    role: string;
  }[];
  matches: {
    ref: string;
    rule_id: string;
    explanation: { step: string; summary: string; event_id: string | null }[];
  }[];
  risk_factors: { name: string; contribution: number; reason: string }[];
  actions: { action_type: string; target_id: string; status: string }[];
  catalog: {
    action_type: string;
    target_type: string;
    description: string;
    candidates: { id: string; label: string; facts: Record<string, unknown>; evidence: string[] }[];
  }[];
}

export interface Cited {
  text: string;
  citations: string[];
}
export interface Recommendation {
  action_type: string;
  target_id: string;
  target_label: string;
  reason: string;
  citations: string[];
  urgency: 'now' | 'soon' | 'consider';
}
export interface AnalyzeResponse {
  provider: string;
  model: string;
  prompt_version: string;
  latency_ms: number;
  inputs_hash: string;
  summary: Cited;
  narrative: Cited[];
  recommendations: Recommendation[];
  grounding: { grounded: boolean; checked: number; dropped: { item: string; why: string }[]; notes: string[] };
}

export interface AiClient {
  analyze(req: AnalyzeRequest): Promise<AnalyzeResponse>;
}

export function httpAiClient(url: string, token?: string, timeoutMs = 90_000): AiClient {
  return {
    async analyze(req) {
      const res = await fetch(`${url.replace(/\/$/, '')}/v1/analyze`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
        body: JSON.stringify(req),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) throw new Error(`AI service answered ${res.status}`);
      return (await res.json()) as AnalyzeResponse;
    },
  };
}

export const aiMode = (env: Record<string, string | undefined>): AiMode => {
  const m = (env.AI_ACTIONS ?? 'auto').toLowerCase();
  return m === 'propose' || m === 'off' ? m : 'auto';
};

export function aiClientFromEnv(env: Record<string, string | undefined>): AiClient | null {
  if (!env.AI_SERVICE_URL) return null;
  return httpAiClient(env.AI_SERVICE_URL, env.AI_SERVICE_TOKEN, Number(env.AI_TIMEOUT_S ?? 90) * 1000 + 5_000);
}

const MAX_EVENTS = 150;
const MAX_CANDIDATES = 20;
const CLOSED = ['resolved', 'closed', 'false_positive'];

function targetsFor(ctx: ResponseContext, action: ActionType): ActionTarget[] {
  switch (ACTIONS[action].target) {
    case 'asset':
      return ctx.hosts;
    case 'identity':
      return action === 'disable_account' ? [...ctx.createdAccounts, ...ctx.accounts] : ctx.accounts;
    case 'process':
      return ctx.processes.filter((p) => !p.facts.system_process);
    case 'file':
      return ctx.files;
    case 'ip':
      return ctx.ips;
    case 'membership':
      return ctx.memberships;
  }
}

/** Run AI analysis for one incident. `force` re-runs even when the inputs did not change. */
export async function analyzeIncident(
  d: WorkerDeps,
  tenantId: string,
  incidentId: string,
  client: AiClient,
  opts: { force?: boolean; executor?: ResponseExecutor } = {},
): Promise<{ skipped?: string; outputs?: number; created?: number; executed?: number; awaiting?: number }> {
  const g = await d.graph.get(d.app, tenantId);

  // 1. Read everything the request needs (short transaction; the HTTP call happens outside it).
  const prep = await withTenant(d.app, tenantId, async (tx) => {
    const inc = await tx.incident.findUnique({ where: { id: incidentId } });
    if (!inc || inc.mergedInto || CLOSED.includes(inc.status)) return null;
    const draft = await incidentDraft(tx, tenantId, incidentId);
    if (!draft) return null;
    const evRows = await tx.normalizedEvent.findMany({
      where: { id: { in: draft.eventIds } },
      select: { id: true, eventTime: true, hostname: true, action: true, techniqueIds: true, document: true },
      orderBy: { eventTime: 'asc' },
    });
    const events = new Map(evRows.map((r) => [r.id, r.document as unknown as NormalizedEvent]));
    const ctx = buildResponseContext(g, draft, events, inc.riskScore ?? 0);
    const triggers = new Set(draft.triggerEventIds);
    const picked = [...evRows.filter((r) => triggers.has(r.id)), ...evRows.filter((r) => !triggers.has(r.id))]
      .slice(0, MAX_EVENTS)
      .sort((a, b) => a.eventTime.getTime() - b.eventTime.getTime() || a.id.localeCompare(b.id));
    const matches = await tx.correlationMatch.findMany({
      where: { tenantId, incidentId },
      orderBy: { createdAt: 'asc' },
      take: 30,
    });
    const risk = await tx.riskScore.findFirst({ where: { tenantId, incidentId }, orderBy: { computedAt: 'desc' } });
    const actions = await tx.responseAction.findMany({
      where: { tenantId, incidentId },
      select: { actionType: true, targetId: true, status: true, idempotencyKey: true },
    });
    const tenant = await tx.tenant.findUnique({ where: { id: tenantId }, select: { settings: true } });
    const policy = policyFor((tenant?.settings ?? {}) as Record<string, unknown>, d.env);
    const last = await tx.aiOutput.findFirst({
      where: { tenantId, incidentId, kind: 'recommendations' },
      orderBy: { createdAt: 'desc' },
      select: { inputsHash: true },
    });

    const req: AnalyzeRequest = {
      tenant_id: tenantId,
      incident: {
        id: inc.id,
        number: inc.number,
        title: inc.title,
        severity: inc.severity,
        status: inc.status,
        risk_score: inc.riskScore,
        techniques: inc.techniques,
        tactics: inc.tactics,
        first_seen: inc.firstSeen.toISOString(),
        last_seen: inc.lastSeen.toISOString(),
      },
      entities: [
        ...ctx.hosts.map((t) => ({ ref: t.id, type: 'asset', name: t.label, role: 'involved', facts: t.facts })),
        ...ctx.accounts.map((t) => ({ ref: t.id, type: 'identity', name: t.label, role: 'involved', facts: t.facts })),
        ...ctx.createdAccounts.map((t) => ({
          ref: t.id,
          type: 'identity',
          name: t.label,
          role: 'created',
          facts: t.facts,
        })),
        ...ctx.ips.map((t) => ({ ref: t.id, type: 'ip', name: t.label, role: 'destination', facts: t.facts })),
      ],
      events: picked.map((r) => ({
        ref: r.id,
        time: r.eventTime.toISOString(),
        host: r.hostname,
        action: r.action,
        summary: summarizeEvent(r.document as unknown as NormalizedEvent),
        techniques: r.techniqueIds,
        role: triggers.has(r.id) ? 'trigger' : 'member',
      })),
      matches: matches.map((m) => ({
        ref: m.id,
        rule_id: m.ruleId,
        explanation: ((m.explanation ?? []) as { step: string; summary: string; eventId?: string }[])
          .slice(0, 10)
          .map((s) => ({ step: s.step, summary: s.summary, event_id: s.eventId ?? null })),
      })),
      risk_factors: ((risk?.factors ?? []) as { name: string; contribution: number; reason?: string }[]).map((f) => ({
        name: f.name,
        contribution: f.contribution,
        reason: f.reason ?? f.name,
      })),
      actions: actions.map((a) => ({ action_type: a.actionType, target_id: a.targetId, status: a.status })),
      catalog: (Object.keys(ACTIONS) as ActionType[])
        .map((type) => ({
          action_type: type,
          target_type: ACTIONS[type].target,
          description: ACTIONS[type].description,
          candidates: targetsFor(ctx, type)
            .slice(0, MAX_CANDIDATES)
            .map((t) => ({ id: t.id, label: t.label, facts: t.facts, evidence: ctx.evidence.get(t.id) ?? [] })),
        }))
        .filter((c) => c.candidates.length),
    };
    // Hosts come from the graph without event links; tie each to the incident events seen on it.
    for (const c of req.catalog)
      for (const cand of c.candidates)
        if (c.target_type === 'asset' && !cand.evidence.length) {
          const host = cand.label.split('.')[0]!.toLowerCase();
          cand.evidence = req.events
            .filter((e) => e.host && e.host.split('.')[0]!.toLowerCase() === host)
            .slice(0, 20)
            .map((e) => e.ref);
        } else if (c.target_type === 'identity' && !cand.evidence.length) {
          // Accounts come from the incident's entities; tie each to the events that name it.
          const user = cand.label.split('\\').pop()!.toLowerCase();
          if (user.length > 2)
            cand.evidence = req.events
              .filter((e) => e.summary.toLowerCase().includes(user))
              .slice(0, 20)
              .map((e) => e.ref);
        }
    const inputsHash = sha256(JSON.stringify(req));
    return {
      req,
      inputsHash,
      unchanged: last?.inputsHash === inputsHash,
      ctx,
      policy,
      riskScore: inc.riskScore ?? 0,
      keys: new Set(actions.map((a) => a.idempotencyKey)),
    };
  });
  if (!prep) return { skipped: 'incident closed, merged or missing' };
  if (prep.unchanged && !opts.force) return { skipped: 'inputs unchanged since the last analysis' };

  // 2. Ask the AI service.
  const out = await client.analyze(prep.req);

  // 3. Store the answer and act on what is grounded.
  const mode = aiMode(d.env);
  const executor = opts.executor ?? new SimulatedExecutor();
  const now = d.now().toISOString();
  return withTenant(
    d.app,
    tenantId,
    async (tx) => {
      const base = {
        tenantId,
        incidentId,
        provider: out.provider,
        model: out.model,
        promptVersion: out.prompt_version,
        inputsHash: prep.inputsHash,
        grounded: out.grounding.grounded,
        groundingReport: out.grounding as unknown as Prisma.InputJsonValue,
        latencyMs: out.latency_ms,
      };
      const rows: { kind: string; output: unknown; citations: string[] }[] = [
        { kind: 'summary', output: out.summary, citations: out.summary.citations },
        {
          kind: 'narrative',
          output: out.narrative,
          citations: [...new Set(out.narrative.flatMap((n) => n.citations))],
        },
        {
          kind: 'recommendations',
          output: out.recommendations,
          citations: [...new Set(out.recommendations.flatMap((r) => r.citations))],
        },
      ];
      for (const r of rows)
        await tx.aiOutput.create({
          data: { ...base, kind: r.kind, output: r.output as Prisma.InputJsonValue, citations: r.citations },
        });
      await audit(tx, tenantId, {
        actorType: 'ai',
        actorId: null,
        action: 'ai.analysis',
        targetType: 'incident',
        targetId: incidentId,
        details: {
          provider: out.provider,
          model: out.model,
          prompt_version: out.prompt_version,
          grounded: out.grounding.grounded,
          recommendations: out.recommendations.length,
          dropped: out.grounding.dropped.length,
        },
      });

      let created = 0;
      let executed = 0;
      let awaiting = 0;
      if (mode === 'off') return { outputs: rows.length, created, executed, awaiting };
      const eventIds = new Set(prep.req.events.map((e) => e.ref));
      for (const rec of out.recommendations) {
        const type = rec.action_type as ActionType;
        if (!ACTIONS[type]) continue; // the service grounds this already; never trust it blindly
        const target = targetsFor(prep.ctx, type).find((t) => t.id === rec.target_id);
        if (!target) continue;
        const key = sha256(`${incidentId}|${type}|${target.type}|${target.id}`); // same key as a playbook step
        if (prep.keys.has(key)) continue;
        prep.keys.add(key);
        const dm = decideMode(prep.policy, type, target, prep.riskScore);
        const forced = mode === 'propose' && dm.mode === 'auto';
        const p: ProposedAction = {
          incidentId,
          playbookId: null,
          actionType: type,
          target,
          params: { ai: { provider: out.provider, model: out.model, urgency: rec.urgency } },
          riskLevel: dm.risk,
          mode: forced ? 'approval_required' : dm.mode,
          reason: `AI (${out.provider}): ${rec.reason}`.slice(0, 500),
          modeReason: forced ? 'AI_ACTIONS=propose: AI recommendations wait for an analyst' : dm.why,
          proposedBy: 'ai',
          idempotencyKey: key,
          evidenceEventIds: rec.citations.filter((c) => eventIds.has(c)),
        };
        const a = openAction(tenantId, p, prep.policy, now);
        if (a.status === 'approved') await run(a, executor, now, 'policy');
        await insertAction(tx, tenantId, a);
        created++;
        if (a.status === 'succeeded') executed++;
        if (a.status === 'awaiting_approval') awaiting++;
        await audit(tx, tenantId, {
          actorType: 'ai',
          actorId: null,
          action: `response.action.${a.status}`,
          targetType: 'response_action',
          targetId: a.id,
          details: {
            incident_id: incidentId,
            action: a.actionType,
            target: a.target.label,
            risk: a.riskLevel,
            mode: a.mode,
            why: a.modeReason,
            provider: out.provider,
          },
        });
      }
      return { outputs: rows.length, created, executed, awaiting };
    },
    { timeout: 60_000 },
  );
}
