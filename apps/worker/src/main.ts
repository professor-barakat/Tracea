import { writeFileSync } from 'node:fs';
import { createClients } from '@tracea/db';
import { makeDeps } from './deps.js';
import { drain, tick } from './runner.js';
import { neo4jProjector, type Projector } from './stages/graph.js';
import { sweep } from './stages/sweeper.js';
import { replayDeadLetters } from './outbox.js';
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

const dlIdx = process.argv.indexOf('--replay-dead-letters');
if (dlIdx > 0) {
  const queue = process.argv[dlIdx + 1]?.startsWith('--') ? undefined : process.argv[dlIdx + 1];
  deps.log.info({ queue: queue ?? 'all', replayed: await replayDeadLetters(system, queue) }, 'dead letters requeued');
} else if (process.argv.includes('--once')) {
  deps.log.info({ ...(await drain(deps, { projector })) }, 'drained');
} else {
  const POLL_MS = Number(env.WORKER_POLL_MS ?? 500);
  const SWEEP_MS = Number(env.WORKER_SWEEP_MS ?? 60_000);
  let lastSweep = 0;
  const dests: Destination[] = ['normalize', 'correlate', 'graph', 'risk', 'response', 'ai', 'report'];
  deps.log.info({ poll_ms: POLL_MS, graph_backend: projector ? 'neo4j' : 'memory' }, 'worker started');
  // Heartbeat for the container healthcheck: the file's mtime is the last loop the worker finished.
  const HEARTBEAT = env.WORKER_HEARTBEAT_FILE ?? '/tmp/tracea-worker.alive';
  let lastBeat = 0;
  while (!stopping) {
    if (Date.now() - lastBeat > 5000) {
      lastBeat = Date.now();
      try {
        writeFileSync(HEARTBEAT, String(lastBeat));
      } catch {
        /* read-only filesystem: healthcheck just won't pass */
      }
    }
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
