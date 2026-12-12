import type { WorkerDeps } from './deps.js';
import { byTenant, claim, complete, fail, type Destination, type OutboxRow } from './outbox.js';
import { correlateTenant } from './stages/correlate.js';
import { projectBatch, type Projector } from './stages/graph.js';
import { normalizeBatch } from './stages/normalize.js';
import { aiClientFromEnv, analyzeIncident, type AiClient } from './stages/ai.js';
import { respondToIncident } from './stages/response.js';
import { writeIncidentReport } from './stages/report.js';
import { scoreIncident } from './stages/risk.js';

export interface RunnerOptions {
  projector?: Projector | null;
  batch?: Partial<Record<Destination, number>>;
  /** AI service client; defaults to AI_SERVICE_URL. Null disables the stage. */
  ai?: AiClient | null;
}

const BATCH: Record<Destination, number> = {
  normalize: 500,
  correlate: 50,
  graph: 2000,
  risk: 50,
  response: 50,
  ai: 10,
  report: 10,
};

/** One pass over a destination: claim, process per tenant, complete or fail. Returns rows handled. */
export async function tick(d: WorkerDeps, dest: Destination, opts: RunnerOptions = {}): Promise<number> {
  // A model on a CPU can take minutes; give AI rows a longer lease so they are not picked up twice.
  const rows = await claim(d.system, dest, opts.batch?.[dest] ?? BATCH[dest], dest === 'ai' ? 600 : 120);
  if (!rows.length) return 0;
  for (const [tenant, list] of byTenant(rows)) {
    try {
      await handle(d, dest, tenant, list, opts);
      await complete(
        d.system,
        list.map((r) => r.id),
      );
    } catch (err) {
      d.log.error({ dest, tenant, rows: list.length, err: (err as Error).message }, 'stage failed');
      if (list.length === 1) {
        await fail(d.system, dest, list, err);
        continue;
      }
      // One bad row must not take its batch-mates down with it: retry the rows one by one, so only the
      // poison row counts an attempt and, after MAX_ATTEMPTS, goes to the dead-letter table (BE-36).
      for (const row of list) {
        try {
          await handle(d, dest, tenant, [row], opts);
          await complete(d.system, [row.id]);
        } catch (e) {
          await fail(d.system, dest, [row], e);
        }
      }
    }
  }
  return rows.length;
}

/**
 * `tick` for the long-running loop: a database outage (or any error outside a stage) is logged and reported as
 * `null` instead of crashing the process, so the worker waits and picks up where it left off when the database
 * is back. Leases make that safe: rows claimed before the outage are claimed again once their lease runs out.
 */
export async function safeTick(d: WorkerDeps, dest: Destination, opts: RunnerOptions = {}): Promise<number | null> {
  try {
    return await tick(d, dest, opts);
  } catch (err) {
    d.log.error({ dest, err: (err as Error).message.slice(0, 500) }, 'worker tick failed');
    return null;
  }
}

async function handle(d: WorkerDeps, dest: Destination, tenant: string, rows: OutboxRow[], opts: RunnerOptions) {
  switch (dest) {
    case 'normalize': {
      const r = await normalizeBatch(d, tenant, rows);
      d.log.info({ tenant, ...r }, 'normalized');
      return;
    }
    case 'correlate': {
      // Triggers coalesce: one run drains everything uncorrelated for the tenant.
      const r = await correlateTenant(d, tenant);
      if (r.busy) throw new Error('correlation busy for tenant (another worker holds it)');
      if (r.events)
        d.log.info({ tenant, events: r.events, matches: r.matches, incidents: r.incidents.length }, 'correlated');
      return;
    }
    case 'graph':
      await projectBatch(d, opts.projector ?? null, tenant, rows);
      return;
    case 'risk':
      for (const id of new Set(rows.map((r) => r.aggregate_id))) {
        const r = await scoreIncident(d, tenant, id);
        if (r) d.log.info({ tenant, incident: id, ...r }, 'risk scored');
      }
      return;
    case 'response':
      for (const id of new Set(rows.map((r) => r.aggregate_id))) {
        const r = await respondToIncident(d, tenant, id);
        if (r.created) d.log.info({ tenant, incident: id, ...r }, 'response planned');
      }
      return;
    case 'ai': {
      const client = opts.ai === undefined ? aiClientFromEnv(d.env) : opts.ai;
      if (!client) return; // no AI service configured: nothing to do
      const force = new Set(
        rows.filter((r) => (r.payload as { force?: boolean } | null)?.force).map((r) => r.aggregate_id),
      );
      for (const id of new Set(rows.map((r) => r.aggregate_id))) {
        const r = await analyzeIncident(d, tenant, id, client, { force: force.has(id) });
        d.log.info({ tenant, incident: id, ...r }, r.skipped ? 'ai skipped' : 'ai analysed');
      }
      return;
    }
    case 'report':
      for (const row of rows) {
        const p = (row.payload ?? {}) as { trigger?: string; requested_by?: string };
        const r = await writeIncidentReport(d, tenant, row.aggregate_id, p.trigger ?? 'manual', p.requested_by ?? null);
        d.log.info({ tenant, incident: row.aggregate_id, ...r }, 'report written');
      }
      return;
  }
}

const ORDER: Destination[] = ['normalize', 'correlate', 'graph', 'risk', 'response', 'ai', 'report'];

/** Run every stage until no destination has work. Used by tests, the replay tool and `worker --once`. */
export async function drain(
  d: WorkerDeps,
  opts: RunnerOptions = {},
  maxRounds = 10_000,
): Promise<Record<Destination, number>> {
  const done: Record<Destination, number> = {
    normalize: 0,
    correlate: 0,
    graph: 0,
    risk: 0,
    response: 0,
    ai: 0,
    report: 0,
  };
  for (let i = 0; i < maxRounds; i++) {
    let any = 0;
    for (const dest of ORDER) {
      const n = await tick(d, dest, opts);
      done[dest] += n;
      any += n;
    }
    if (!any) break;
  }
  return done;
}
