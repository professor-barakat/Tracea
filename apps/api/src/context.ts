import type { PrismaClient } from '@tracea/db';
import type { ApiConfig } from './config.js';
import type { GraphService } from './services/graph.js';

export interface Deps {
  config: ApiConfig;
  app: PrismaClient; // RLS role
  system: PrismaClient; // owner role, pre-tenant lookups only
  graph: GraphService;
}

export type Role = 'admin' | 'soc_manager' | 'analyst' | 'viewer';
export interface Principal {
  kind: 'user' | 'api_key';
  tenantId: string;
  userId: string | null;
  role: Role | null;
  name: string;
  sourceId: string | null; // api keys are bound to one data source
  keyPrefix: string | null;
}

declare module 'fastify' {
  interface FastifyRequest {
    principal: Principal | null;
  }
}
