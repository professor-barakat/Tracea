import { createClients } from '@tracea/db';
import { makeDeps } from './deps.js';
import { drain, tick } from './runner.js';
import { neo4jProjector, type Projector } from './stages/graph.js';
import { sweep } from './stages/sweeper.js';
import type { Destination } from './outbox.js';

const env = process.env;
const { app, system } = createClients(env);
const deps = makeDeps(app, system, env);
const projector: Projector | null =
  env.GRAPH_BACKEND === 'neo4j' && env.NEO4J_URI
    ? await neo4jProjector(env.NEO4J_URI, env.NEO4J_USER ?? 'neo4j', env.NEO4J_PASSWORD ?? '')
    : null;

let stopping = false;
const stop = () => {
  stopping = true;
};
process.on('SIGINT', stop);
process.on('SIGTERM', stop);

if (process.argv.includes('--once')) {
  deps.log.info({ ...(await drain(deps, { projector })) }, 'drained');
} else {
  const POLL_MS = Number(env.WORKER_POLL_MS ?? 500);
  const SWEEP_MS = Number(env.WORKER_SWEEP_MS ?? 60_000);
  let lastSweep = 0;
  const dests: Destination[] = ['normalize', 'correlate', 'graph', 'risk', 'response', 'ai'];
  deps.log.info({ poll_ms: POLL_MS, graph_backend: projector ? 'neo4j' : 'memory' }, 'worker started');
  while (!stopping) {
    let n = 0;
    for (const dest of dests) n += await tick(deps, dest, { projector });
    if (Date.now() - lastSweep > SWEEP_MS) {
      lastSweep = Date.now();
      try {
        deps.log.info({ ...(await sweep(deps)) }, 'swept');
      } catch (err) {
        deps.log.error({ err: (err as Error).message }, 'sweep failed');
      }
    }
    if (!n) await new Promise((r) => setTimeout(r, POLL_MS));
  }
}
await projector?.close();
await app.$disconnect();
await system.$disconnect();
