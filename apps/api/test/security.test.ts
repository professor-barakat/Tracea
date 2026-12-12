import { randomUUID } from 'node:crypto';
import { createClients, GraphCache, withTenant } from '@tracea/db';
import { seedTenant } from '@tracea/scripts/seed';
import { silentLogger } from '@tracea/worker/deps';
import { drain } from '@tracea/worker/runner';
import type { FastifyInstance } from 'fastify';
import { SignJWT } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildApp } from '../src/app.js';
import { signAccess } from '../src/auth/crypto.js';
import { loadConfig } from '../src/config.js';
import { GraphService } from '../src/services/graph.js';

const run = process.env.DATABASE_URL && process.env.APP_DATABASE_URL ? describe : describe.skip;

/**
 * Security tests (BE-37): authentication, the role matrix on every route, tenant isolation (API and row-level
 * security), injection, rate limits, secret redaction and what errors give away. Report: docs/testing/security.md.
 */
run('TRACEA API security', () => {
  const { app, system } = createClients();
  const secret = randomUUID() + randomUUID();
  const env = { ...process.env, JWT_SECRET: secret, CORS_ORIGINS: 'http://localhost:5173' };
  const config = loadConfig(env);
  const deps = { config, app, system, graph: new GraphService(app) };
  let f: FastifyInstance;
  const A = { id: randomUUID(), slug: `sec-a-${Date.now()}` };
  const B = { id: randomUUID(), slug: `sec-b-${Date.now()}` };
  const password = randomUUID();
  const tokens: Record<string, string> = {};
  const users: Record<string, string> = {};
  let apiKey = '';
  let incidentId = '';
  // A made-up lab secret in a PsExec command line; it must never be stored or served in clear.
  const SECRET_PW = `Lab-${randomUUID().slice(0, 8)}-pw`;

  const call = async (method: string, url: string, who?: string, body?: unknown, inst?: FastifyInstance) => {
    const auth = who === undefined ? undefined : who.startsWith('raw:') ? who.slice(4) : tokens[who];
    const r = await (inst ?? f).inject({
      method: method as 'GET',
      url,
      headers: auth ? { authorization: auth.startsWith('trk_') ? `ApiKey ${auth}` : `Bearer ${auth}` } : {},
      ...(body !== undefined ? { payload: body as object } : {}),
    });
    return { status: r.statusCode, text: r.body, headers: r.headers };
  };

  const at = (min: number) => new Date(Date.parse('2020-09-22T08:00:00Z') + min * 60_000).toISOString();
  const sysmon = { Channel: 'Microsoft-Windows-Sysmon/Operational', SourceName: 'Microsoft-Windows-Sysmon' };
  const events = [
    {
      ...sysmon,
      '@timestamp': at(0),
      Hostname: 'WORKSTATION5.theshire.local',
      RecordNumber: 1,
      EventID: 1,
      UtcTime: at(0).replace('T', ' ').replace('Z', ''),
      User: 'THESHIRE\\pgustavo',
      Image: 'C:\\Users\\pgustavo\\Downloads\\PsExec.exe',
      OriginalFileName: 'psexec.c',
      CommandLine: `PsExec.exe \\\\WORKSTATION6 -u THESHIRE\\pgustavo -p ${SECRET_PW} cmd.exe`,
      ProcessGuid: '{297bc33e-0000-0000-0000-000000000101}',
      ProcessId: '1111',
      ParentImage: 'C:\\Windows\\System32\\cmd.exe',
      ParentCommandLine: 'cmd.exe',
      ParentProcessGuid: '{297bc33e-0000-0000-0000-000000000100}',
      ParentProcessId: '1000',
    },
    {
      ...sysmon,
      '@timestamp': at(1),
      Hostname: 'WORKSTATION5.theshire.local',
      RecordNumber: 2,
      EventID: 10,
      UtcTime: at(1).replace('T', ' ').replace('Z', ''),
      SourceImage: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      SourceProcessGUID: '{297bc33e-0000-0000-0000-000000000102}',
      SourceProcessId: '2222',
      TargetImage: 'C:\\windows\\system32\\lsass.exe',
      TargetProcessGUID: '{297bc33e-0000-0000-0001-000000000001}',
      GrantedAccess: '0x1010',
    },
  ];

  beforeAll(async () => {
    for (const t of [A, B])
      await seedTenant(
        system,
        { ...t, name: t.slug, timezone: 'UTC', source: 'windows', reference: 'theshire' },
        password,
      );
    f = await buildApp(deps, { logger: false });
    for (const r of ['admin', 'soc.manager', 'analyst', 'viewer']) {
      const res = await call('POST', '/v1/auth/login', undefined, {
        tenant: A.slug,
        email: `${r}@${A.slug}.local`,
        password,
      });
      expect(res.status).toBe(200);
      tokens[r] = String(JSON.parse(res.text).access_token);
      users[r] = String(JSON.parse((await call('GET', '/v1/auth/me', r)).text).id ?? '');
    }
    const b = await call('POST', '/v1/auth/login', undefined, {
      tenant: B.slug,
      email: `admin@${B.slug}.local`,
      password,
    });
    tokens.otherTenant = String(JSON.parse(b.text).access_token);
    const src = JSON.parse((await call('GET', '/v1/sources', 'admin')).text) as { items: { id: string }[] };
    const made = await call('POST', `/v1/sources/${src.items[0]!.id}/keys`, 'admin');
    expect(made.status, made.text).toBe(201);
    apiKey = String(JSON.parse(made.text).key);
    const ing = await call('POST', '/v1/ingest', `raw:${apiKey}`, {
      schema_version: '1.0',
      batch_id: 'sec-1',
      events: events.map((p) => ({ payload: p })),
    });
    expect(ing.status, ing.text).toBe(202);
    await drain({
      app,
      system,
      graph: new GraphCache(),
      env: {},
      log: silentLogger,
      now: () => new Date('2020-09-22T09:00:00Z'),
    });
    const list = JSON.parse((await call('GET', '/v1/incidents', 'viewer')).text) as { items: { id: string }[] };
    expect(list.items.length).toBeGreaterThan(0);
    incidentId = list.items[0]!.id;
  }, 180_000);
  afterAll(async () => {
    await f?.close();
    await app.$disconnect();
    await system.$disconnect();
  });

  describe('authentication', () => {
    const protectedGets = [
      '/v1/incidents',
      '/v1/actions',
      '/v1/audit',
      '/v1/audit/verify',
      '/v1/users',
      '/v1/sources',
      '/v1/settings/response',
      '/v1/auth/me',
    ];
    it('refuses every protected route without a token, with garbage, or with a forged token', async () => {
      const otherSecret = new TextEncoder().encode(randomUUID() + randomUUID());
      const forged = await signAccess(
        { sub: randomUUID(), tid: A.id, role: 'admin', name: 'x' },
        otherSecret,
        'tracea',
        600,
      );
      // alg "none": an unsigned token claiming admin
      const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
      const unsigned = `${b64({ alg: 'none', typ: 'JWT' })}.${b64({ sub: 'x', tid: A.id, role: 'admin', iss: 'tracea', aud: 'tracea-api', exp: 9999999999 })}.`;
      const expired = await new SignJWT({ tid: A.id, role: 'admin', name: 'x' })
        .setProtectedHeader({ alg: 'HS256' })
        .setSubject(randomUUID())
        .setIssuer('tracea')
        .setAudience('tracea-api')
        .setIssuedAt(1_600_000_000)
        .setExpirationTime(1_600_000_600)
        .sign(config.jwtSecret);
      for (const url of [...protectedGets, `/v1/incidents/${incidentId}`])
        for (const who of [undefined, 'raw:not-a-token', `raw:${forged}`, `raw:${unsigned}`, `raw:${expired}`])
          expect({ url, who: who?.slice(0, 12), status: (await call('GET', url, who)).status }).toMatchObject({
            status: 401,
          });
    });

    it('keeps API keys and user tokens to their own routes', async () => {
      expect((await call('GET', '/v1/incidents', `raw:${apiKey}`)).status).toBe(401);
      expect(
        (await call('POST', '/v1/ingest', 'admin', { schema_version: '1.0', event: { payload: {} } })).status,
      ).toBe(401);
      const wrong = apiKey.slice(0, -4) + 'AAAA';
      expect(
        (await call('POST', '/v1/ingest', `raw:${wrong}`, { schema_version: '1.0', event: { payload: {} } })).status,
      ).toBe(401);
    });

    it('does not tell a wrong password from an unknown user or tenant', async () => {
      const a = await call('POST', '/v1/auth/login', undefined, {
        tenant: A.slug,
        email: `viewer@${A.slug}.local`,
        password: 'wrong-wrong',
      });
      const b = await call('POST', '/v1/auth/login', undefined, {
        tenant: A.slug,
        email: `nobody@${A.slug}.local`,
        password: 'wrong-wrong',
      });
      const c = await call('POST', '/v1/auth/login', undefined, {
        tenant: 'no-such-tenant',
        email: 'x@y.local',
        password: 'wrong-wrong',
      });
      expect([a.status, b.status, c.status]).toEqual([401, 401, 401]);
      expect(JSON.parse(a.text).message).toBe(JSON.parse(b.text).message);
      expect(JSON.parse(a.text).message).toBe(JSON.parse(c.text).message);
    });
  });

  describe('role matrix', () => {
    // [method, path, lowest role allowed]. Every role below it must be refused.
    const id = () => incidentId;
    const routes: [string, () => string, string, unknown?][] = [
      ['GET', () => '/v1/sources', 'soc_manager'],
      ['GET', () => '/v1/audit', 'soc_manager'],
      ['GET', () => '/v1/audit/verify', 'soc_manager'],
      ['POST', () => '/v1/sources', 'admin', { name: 'x', source_type: 'edr' }],
      ['POST', () => `/v1/sources/${randomUUID()}/keys`, 'admin'],
      ['DELETE', () => `/v1/keys/${randomUUID()}`, 'admin'],
      ['PUT', () => '/v1/settings/response', 'admin', { mode: 'manual' }],
      ['POST', () => '/v1/directory/import', 'admin', {}],
      ['POST', () => '/v1/vulnerabilities/import', 'admin', { vulnerabilities: [] }],
      ['PATCH', () => `/v1/incidents/${id()}`, 'analyst', { assignee: null, version: 1 }],
      ['POST', () => `/v1/incidents/${id()}/notes`, 'analyst', { body: 'note' }],
      ['POST', () => `/v1/incidents/${id()}/merge`, 'analyst', { incident_ids: [randomUUID()], reason: 'same attack' }],
      ['POST', () => `/v1/incidents/${id()}/split`, 'analyst', { event_ids: [randomUUID()], reason: 'two attacks' }],
      ['POST', () => `/v1/incidents/${id()}/transitions`, 'analyst', { to: 'triaged' }],
      ['POST', () => `/v1/incidents/${id()}/actions`, 'analyst', { type: 'isolate_host' }],
      ['POST', () => `/v1/incidents/${id()}/reports`, 'analyst', {}],
      ['POST', () => `/v1/incidents/${id()}/ai/analyze`, 'analyst', {}],
      ['POST', () => `/v1/actions/${randomUUID()}/decision`, 'analyst', { decision: 'approve' }],
      ['POST', () => `/v1/actions/${randomUUID()}/rollback`, 'analyst', {}],
      ['POST', () => `/v1/actions/${randomUUID()}/retry`, 'analyst'],
    ];
    const order = ['viewer', 'analyst', 'soc_manager', 'admin'];
    const login: Record<string, string> = {
      viewer: 'viewer',
      analyst: 'analyst',
      soc_manager: 'soc.manager',
      admin: 'admin',
    };
    it('refuses every role below the one a route needs', async () => {
      for (const [method, path, min, body] of routes)
        for (const role of order.slice(0, order.indexOf(min))) {
          const r = await call(method, path(), login[role], body);
          // Schema validation may answer first (400); the point is that the call never succeeds.
          expect({ method, route: path(), role, status: r.status }).toMatchObject({
            status: expect.toSatisfy((s: number) => s === 403 || s === 400) as number,
          });
        }
    });
  });

  describe('tenant isolation', () => {
    it('serves none of tenant A to an admin of tenant B', async () => {
      for (const url of [
        `/v1/incidents/${incidentId}`,
        `/v1/incidents/${incidentId}/timeline`,
        `/v1/incidents/${incidentId}/graph`,
        `/v1/incidents/${incidentId}/replay`,
        `/v1/incidents/${incidentId}/prediction`,
        `/v1/incidents/${incidentId}/reports`,
        `/v1/incidents/${incidentId}/ai`,
      ]) {
        const r = await call('GET', url, 'otherTenant');
        if (r.status !== 404) throw new Error(`${url} -> ${r.status} ${r.text.slice(0, 300)}`);
      }
      for (const url of ['/v1/incidents', '/v1/actions', '/v1/audit']) {
        // B sees its own rows (its audit log has its own sign-ins), never one that names tenant A or its incident.
        const t = (await call('GET', url, 'otherTenant')).text;
        expect({ url, leaks: t.includes(incidentId) || t.includes(A.id) || t.includes(A.slug) }).toEqual({
          url,
          leaks: false,
        });
      }
      expect(JSON.parse((await call('GET', '/v1/incidents', 'otherTenant')).text).items).toEqual([]);
      expect(
        (await call('PATCH', `/v1/incidents/${incidentId}`, 'otherTenant', { assignee: null, version: 1 })).status,
      ).toBe(404);
      expect((await call('POST', `/v1/incidents/${incidentId}/notes`, 'otherTenant', { body: 'x' })).status).toBe(404);
      const users = JSON.parse((await call('GET', '/v1/users', 'otherTenant')).text) as { items: { email: string }[] };
      expect(users.items.some((u) => u.email.includes(A.slug))).toBe(false);
    });

    it('row-level security hides tenant A rows even from a query with no tenant filter', async () => {
      const seen = await withTenant(app, B.id, async (tx) => [
        await tx.incident.count(),
        await tx.normalizedEvent.count(),
        await tx.rawEvent.count(),
        await tx.user.count({ where: { tenantId: A.id } }),
      ]);
      expect(seen).toEqual([0, 0, 0, 0]);
      const own = await withTenant(app, A.id, (tx) => tx.incident.count());
      expect(own).toBeGreaterThan(0);
    });
  });

  describe('injection', () => {
    const probes = [
      "' OR 1=1 --",
      "'; DROP TABLE incidents; --",
      '" OR ""="',
      '$where: 1',
      '../../../etc/passwd',
      '<script>alert(1)</script>',
      '%00',
    ];
    it('treats hostile query values as plain text: no error, no extra rows', async () => {
      for (const p of probes) {
        const q = encodeURIComponent(p);
        for (const url of [`/v1/incidents?q=${q}`, `/v1/incidents?status=${q}`, `/v1/incidents?severity=${q}`]) {
          const r = await call('GET', url, 'viewer');
          expect({ url, status: r.status }).toMatchObject({ status: 200 });
          const items = (JSON.parse(r.text) as { items: unknown[] }).items;
          // status/severity values outside the allowed lists are dropped, so those return the normal list;
          // the free-text search must find nothing for these strings.
          if (url.includes('?q=')) expect(items).toEqual([]);
        }
      }
      expect((await call('GET', `/v1/incidents/${encodeURIComponent("1' OR '1'='1")}`, 'viewer')).status).toBe(400);
      expect((await call('GET', '/v1/incidents?limit=100000', 'viewer')).status).toBe(400);
      expect(await withTenant(app, A.id, (tx) => tx.incident.count())).toBeGreaterThan(0);
    });

    it('stores hostile text as text and serves it as JSON, never as a page', async () => {
      const body = `<img src=x onerror=alert(1)> '); DELETE FROM incidents; --`;
      const r = await call('POST', `/v1/incidents/${incidentId}/notes`, 'analyst', { body });
      expect(r.status).toBeLessThan(300);
      const t = await call('GET', `/v1/incidents/${incidentId}/timeline`, 'viewer');
      expect(t.headers['content-type']).toMatch(/application\/json/);
      expect(t.headers['x-content-type-options']).toBe('nosniff');
      expect(await withTenant(app, A.id, (tx) => tx.incident.count())).toBeGreaterThan(0);
    });

    it('refuses login and ingest bodies that do not match their schema', async () => {
      expect(
        (await call('POST', '/v1/auth/login', undefined, { tenant: { $ne: null }, email: 'a', password: 'b' })).status,
      ).toBe(400);
      expect((await call('POST', '/v1/ingest', `raw:${apiKey}`, { schema_version: '1.0', events: 'x' })).status).toBe(
        400,
      );
    });
  });

  describe('secret redaction', () => {
    it('never stores or serves the password from a PsExec command line', async () => {
      const docs = await withTenant(app, A.id, (tx) =>
        tx.normalizedEvent.findMany({ where: { tenantId: A.id }, select: { document: true } }),
      );
      const all = JSON.stringify(docs);
      expect(all).toContain('[REDACTED]');
      expect(all).not.toContain(SECRET_PW);
      for (const url of [
        `/v1/incidents/${incidentId}`,
        `/v1/incidents/${incidentId}/timeline`,
        `/v1/incidents/${incidentId}/graph`,
        `/v1/incidents/${incidentId}/replay`,
        '/v1/audit',
      ])
        expect({ url, leaked: (await call('GET', url, 'soc.manager')).text.includes(SECRET_PW) }).toEqual({
          url,
          leaked: false,
        });
    });

    it('never returns password hashes or API key secrets', async () => {
      const u = await call('GET', '/v1/users', 'admin');
      expect(u.text).not.toMatch(/argon2|password/i);
      const s = await call('GET', '/v1/sources', 'admin');
      expect(s.text).not.toContain(apiKey);
      expect(s.text).not.toContain(apiKey.slice(13));
    });

    it('answers unexpected errors without a stack trace', async () => {
      const r = await call('GET', `/v1/incidents/${incidentId}/events/not-a-uuid`, 'viewer');
      expect(r.status).toBeGreaterThanOrEqual(400);
      expect(r.text).not.toMatch(/at .*\.ts:\d+|PrismaClient|node_modules/);
    });
  });

  describe('rate limits', () => {
    it('slows down password guessing: 10 logins a minute, and locks an account after repeated failures', async () => {
      const own = await buildApp(deps, { logger: false });
      const codes: number[] = [];
      // Unknown accounts, so the per-account lock does not answer first.
      for (let i = 0; i < 12; i++)
        codes.push(
          (
            await call(
              'POST',
              '/v1/auth/login',
              undefined,
              { tenant: A.slug, email: `guess-${i}@${A.slug}.local`, password: `guess-${i}` },
              own,
            )
          ).status,
        );
      expect(codes).toEqual([...Array(10).fill(401), 429, 429]);
      await own.close();

      const lockApp = await buildApp(deps, { logger: false });
      const tries: number[] = [];
      for (let i = 0; i < config.loginMaxFailures + 1; i++)
        tries.push(
          (
            await call(
              'POST',
              '/v1/auth/login',
              undefined,
              { tenant: B.slug, email: `viewer@${B.slug}.local`, password: `guess-${i}` },
              lockApp,
            )
          ).status,
        );
      expect(tries.at(-1)).toBe(423);
      // Locked means locked: the right password is refused too until the lock runs out.
      const right = await call(
        'POST',
        '/v1/auth/login',
        undefined,
        { tenant: B.slug, email: `viewer@${B.slug}.local`, password },
        lockApp,
      );
      expect(right.status).toBe(423);
      await lockApp.close();
    });

    it('caps everything else at 300 requests a minute per client', async () => {
      const own = await buildApp(deps, { logger: false });
      let first429 = 0;
      for (let i = 1; i <= 305; i++)
        if ((await call('GET', '/health', undefined, undefined, own)).status === 429) {
          first429 = i;
          break;
        }
      expect(first429).toBe(301);
      await own.close();
    });
  });
});
