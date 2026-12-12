import { createClients } from '@tracea/db';
import { buildApp } from './app.js';
import { loadConfig } from './config.js';
import { GraphService } from './services/graph.js';

const config = loadConfig();
const { app, system } = createClients();
const f = await buildApp({ config, app, system, graph: new GraphService(app) });
const close = async () => {
  await f.close();
  await app.$disconnect();
  await system.$disconnect();
  process.exit(0);
};
process.on('SIGINT', () => void close());
process.on('SIGTERM', () => void close());
await f.listen({ port: config.port, host: config.host });
