import { GraphCache, type PrismaClient } from '@tracea/db';

export interface Logger {
  info: (o: Record<string, unknown>, msg?: string) => void;
  warn: (o: Record<string, unknown>, msg?: string) => void;
  error: (o: Record<string, unknown>, msg?: string) => void;
}

export interface WorkerDeps {
  app: PrismaClient;
  system: PrismaClient;
  graph: GraphCache;
  env: Record<string, string | undefined>;
  log: Logger;
  /** Overridable clock for tests and replays. */
  now: () => Date;
}

const line = (level: string) => (o: Record<string, unknown>, msg?: string) =>
  process.stdout.write(JSON.stringify({ level, time: new Date().toISOString(), msg, ...o }) + '\n');

export const jsonLogger: Logger = { info: line('info'), warn: line('warn'), error: line('error') };
export const silentLogger: Logger = { info: () => {}, warn: () => {}, error: () => {} };

export function makeDeps(app: PrismaClient, system: PrismaClient, env = process.env, log = jsonLogger): WorkerDeps {
  return { app, system, graph: new GraphCache(), env, log, now: () => new Date() };
}
