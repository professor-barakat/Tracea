import cors from '@fastify/cors';
import rateLimit from '@fastify/rate-limit';
import swagger from '@fastify/swagger';
import swaggerUi from '@fastify/swagger-ui';
import Fastify, { type FastifyInstance } from 'fastify';
import type { Deps } from './context.js';
import { registerAuth, registerErrors } from './plugins.js';
import { actionRoutes } from './routes/actions.js';
import { adminRoutes } from './routes/admin.js';
import { authRoutes } from './routes/auth.js';
import { directoryRoutes } from './routes/directory.js';
import { incidentEditRoutes } from './routes/incident-edit.js';
import { overviewRoutes } from './routes/overview.js';
import { healthRoutes } from './routes/health.js';
import { incidentRoutes } from './routes/incidents.js';
import { ingestRoutes } from './routes/ingest.js';

/** Build the API (BE-01). Kept separate from server.ts so tests can inject requests without a port. */
export async function buildApp(d: Deps, opts: { logger?: boolean } = {}): Promise<FastifyInstance> {
  const f = Fastify({
    logger: opts.logger ?? true,
    bodyLimit: d.config.maxBodyBytes,
    trustProxy: true,
    genReqId: () => crypto.randomUUID(),
    ajv: { customOptions: { removeAdditional: false, coerceTypes: true, allErrors: false } },
  });
  // BigInt ids (audit log) serialize as strings.
  f.setReplySerializer((payload) =>
    JSON.stringify(payload, (_k, v: unknown) => (typeof v === 'bigint' ? v.toString() : v)),
  );
  f.addHook('onSend', async (_req, reply, payload) => {
    reply.header('x-content-type-options', 'nosniff');
    reply.header('referrer-policy', 'no-referrer');
    reply.header('cache-control', 'no-store');
    return payload;
  });
  await f.register(cors, { origin: d.config.corsOrigins, credentials: true });
  await f.register(rateLimit, { global: true, max: d.config.rateLimitPerMin, timeWindow: '1 minute' });
  await f.register(swagger, {
    openapi: {
      info: { title: 'TRACEA API', version: '1.0.0' },
      components: {
        securitySchemes: {
          bearer: { type: 'http', scheme: 'bearer' },
          apiKey: { type: 'apiKey', in: 'header', name: 'Authorization' },
        },
      },
    },
  });
  await f.register(swaggerUi, { routePrefix: '/docs' });
  registerErrors(f);
  registerAuth(f, d);
  healthRoutes(f, d);
  authRoutes(f, d);
  ingestRoutes(f, d);
  incidentRoutes(f, d);
  actionRoutes(f, d);
  adminRoutes(f, d);
  directoryRoutes(f, d);
  incidentEditRoutes(f, d);
  overviewRoutes(f, d);
  return f;
}
