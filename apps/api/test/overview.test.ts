import { randomUUID } from 'node:crypto';
import { createClients, GraphCache } from '@tracea/db';
import { seedTenant } from '@tracea/scripts/seed';
import { silentLogger } from '@tracea/worker/deps';
import { drain } from '@tracea/worker/runner';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { GraphService } from '../src/services/graph.js';

const run = process.env.DATABASE_URL && process.env.APP_DATABASE_URL ? describe : describe.skip;

type Overview = {
  events: { total: number; waiting: number; normalized: number };
  pipeline_pending: number;
  incidents: { total: number; open: number };
};

/** The counts behind the console's empty states: nothing arrived, still processing, incidents ready. */
run('TRACEA data overview', () => {
  const { app, system } = createClients();
  const config = loadConfig({ ...process.env, JWT_SECRET: randomUUID() + randomUUID() });
  let f: FastifyInstance;
  const T = { id: randomUUID(), slug: `ov-${Date.now()}` };
  const password = randomUUID();
  let viewer = '';
  let admin = '';
  const overview = async () => {
    const r = await f.inject({ method: 'GET', url: '/v1/overview', headers: { authorization: `Bearer ${viewer}` } });
    expect(r.statusCode, r.body).toBe(200);
    return JSON.parse(r.body) as Overview;
  };

  beforeAll(async () => {
    await seedTenant(
      system,
      { ...T, name: T.slug, timezone: 'UTC', source: 'windows', reference: 'theshire' },
      password,
    );
    f = await buildApp({ config, app, system, graph: new GraphService(app) }, { logger: false });
    const login = async (who: string) =>
      String(
        (
          JSON.parse(
            (
              await f.inject({
                method: 'POST',
                url: '/v1/auth/login',
                payload: { tenant: T.slug, email: `${who}@${T.slug}.local`, password },
              })
            ).body,
          ) as { access_token: string }
        ).access_token,
      );
    viewer = await login('viewer');
    admin = await login('admin');
  }, 120_000);

  afterAll(async () => {
    await f?.close();
    await app.$disconnect();
    await system.$disconnect();
  });

  it('shows the way from no data to incidents', async () => {
    expect(await overview()).toMatchObject({ events: { total: 0 }, pipeline_pending: 0, incidents: { total: 0 } });

    const auth = { authorization: `Bearer ${admin}` };
    const src = JSON.parse((await f.inject({ method: 'GET', url: '/v1/sources', headers: auth })).body) as {
      items: { id: string }[];
    };
    const key = (
      JSON.parse(
        (await f.inject({ method: 'POST', url: `/v1/sources/${src.items[0]!.id}/keys`, headers: auth })).body,
      ) as {
        key: string;
      }
    ).key;
    const at = '2020-09-22T08:00:00Z';
    const ing = await f.inject({
      method: 'POST',
      url: '/v1/ingest',
      headers: { authorization: `ApiKey ${key}` },
      payload: {
        schema_version: '1.0',
        batch_id: 'ov-1',
        events: [
          {
            payload: {
              Channel: 'Microsoft-Windows-Sysmon/Operational',
              SourceName: 'Microsoft-Windows-Sysmon',
              '@timestamp': at,
              Hostname: 'WORKSTATION5.theshire.local',
              RecordNumber: 1,
              EventID: 10,
              UtcTime: '2020-09-22 08:00:00.000',
              SourceImage: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
              SourceProcessGUID: '{297bc33e-0000-0000-0000-000000000100}',
              SourceProcessId: '2000',
              TargetImage: 'C:\\windows\\system32\\lsass.exe',
              TargetProcessGUID: '{297bc33e-0000-0000-0001-000000000001}',
              GrantedAccess: '0x1010',
            },
          },
        ],
      },
    });
    expect(ing.statusCode, ing.body).toBe(202);
    const waiting = await overview();
    expect(waiting.events).toMatchObject({ total: 1, waiting: 1 });
    expect(waiting.pipeline_pending).toBeGreaterThan(0);

    await drain({
      app,
      system,
      graph: new GraphCache(),
      env: {},
      log: silentLogger,
      now: () => new Date('2020-09-22T09:00:00Z'),
    });
    const done = await overview();
    expect(done.events).toMatchObject({ total: 1, waiting: 0, normalized: 1 });
    expect(done.pipeline_pending).toBe(0);
    expect(done.incidents.total).toBeGreaterThan(0);
  }, 120_000);
});
