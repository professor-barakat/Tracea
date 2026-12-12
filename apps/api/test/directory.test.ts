import { randomInt, randomUUID } from 'node:crypto';
import { createClients, withTenant } from '@tracea/db';
import { seedTenant } from '@tracea/scripts/seed';
import { assetId, identityId, nodeIds } from '@tracea/domain';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { GraphService } from '../src/services/graph.js';

const run = process.env.DATABASE_URL && process.env.APP_DATABASE_URL ? describe : describe.skip;

/** Directory import (BE-22) and vulnerability import (BE-24). */
run('TRACEA directory and vulnerability import', () => {
  const { app, system } = createClients();
  const config = loadConfig({ ...process.env, JWT_SECRET: randomUUID() + randomUUID() });
  const deps = { config, app, system, graph: new GraphService(app) };
  let f: FastifyInstance;
  const A = { id: randomUUID(), slug: `dir-a-${Date.now()}` };
  const B = { id: randomUUID(), slug: `dir-b-${Date.now()}` };
  const password = randomUUID();
  const tokens: Record<string, string> = {};
  const CVE = `CVE-2099-${randomInt(10000, 99999)}`;

  const call = async (method: string, url: string, who: string, body?: unknown) => {
    const r = await f.inject({
      method: method as 'GET',
      url,
      headers: { authorization: `Bearer ${tokens[who]}` },
      ...(body !== undefined ? { payload: body as object } : {}),
    });
    return { status: r.statusCode, json: JSON.parse(r.body || 'null') as Record<string, unknown> };
  };

  const export1 = {
    identities: [
      { sid: 'S-1-5-21-1-2-3-9001', domain: 'THESHIRE', sam: 'helpdesk.amy', kind: 'user', upn: 'amy@theshire.local' },
    ],
    assets: [
      {
        asset_key: 'theshire:FILESRV',
        hostname: 'FILESRV',
        fqdn: 'FILESRV.theshire.local',
        role: 'server',
        criticality: 'high',
        zone: 'servers',
      },
    ],
    ip_assignments: [{ ip: '10.0.1.50', asset: 'theshire:FILESRV', valid_from: '2020-01-01T00:00:00Z' }],
    groups: [
      { name: 'Helpdesk', members: [{ member: 'THESHIRE\\helpdesk.amy', valid_from: '2020-01-01T00:00:00Z' }] },
      {
        name: 'Tier0 Operators',
        privileged: true,
        members: [
          { member: 'Helpdesk', valid_from: '2020-01-01T00:00:00Z' },
          { member: 'THESHIRE\\nobody', valid_from: '2020-01-01T00:00:00Z' },
        ],
      },
    ],
    local_admins: [{ principal: 'Helpdesk', asset: 'FILESRV' }],
  };

  beforeAll(async () => {
    for (const t of [A, B])
      await seedTenant(
        system,
        { ...t, name: t.slug, timezone: 'UTC', source: 'windows', reference: 'theshire' },
        password,
      );
    f = await buildApp(deps, { logger: false });
    for (const [key, tenant, email] of [
      ['admin', A, 'admin'],
      ['analyst', A, 'analyst'],
      ['otherAdmin', B, 'admin'],
    ] as const) {
      const r = await f.inject({
        method: 'POST',
        url: '/v1/auth/login',
        payload: { tenant: tenant.slug, email: `${email}@${tenant.slug}.local`, password },
      });
      tokens[key] = String((JSON.parse(r.body) as { access_token: string }).access_token);
    }
  });

  afterAll(async () => {
    await f?.close();
    await system.assetVulnerability.deleteMany({ where: { vulnerability: { cve: CVE } } });
    await system.vulnerability.deleteMany({ where: { cve: CVE } });
    await app.$disconnect();
    await system.$disconnect();
  });

  it('imports accounts, hosts, nested groups and local admins, and marks members of privileged groups', async () => {
    const r = await call('POST', '/v1/directory/import', 'admin', export1);
    expect(r.status).toBe(200);
    expect(r.json).toMatchObject({
      identities: 1,
      assets: 1,
      ip_assignments: 1,
      groups: 2,
      memberships: 2,
      local_admins: 1,
    });
    expect(r.json.skipped).toEqual(['group Tier0 Operators: unknown member THESHIRE\\nobody']);

    const amy = identityId(A.id, 'S-1-5-21-1-2-3-9001');
    await withTenant(app, A.id, async (tx) => {
      // Amy is in Helpdesk, which is nested in a privileged group, so she is privileged too.
      expect((await tx.identity.findUnique({ where: { id: amy } }))?.privileged).toBe(true);
      const nested = await tx.groupMembership.findFirst({
        where: { groupId: nodeIds.group(A.id, 'Tier0 Operators'), memberGroupId: nodeIds.group(A.id, 'Helpdesk') },
      });
      expect(nested).not.toBeNull();
      const host = await tx.asset.findUnique({ where: { id: assetId(A.id, 'theshire:FILESRV') } });
      expect(host).toMatchObject({ hostname: 'FILESRV', criticality: 'high', source: 'ad_import' });
      // The graph learns the nesting, the admin right and the privilege through the outbox.
      const cmds = (await tx.outboxEvent.findMany({ where: { tenantId: A.id, aggregateId: 'import:ad_import' } })).map(
        (o) =>
          o.payload as {
            kind: string;
            node?: { label: string; id: string; properties: Record<string, unknown> };
            edge?: { type: string; from: { id: string }; to: { id: string } };
          },
      );
      expect(cmds.some((c) => c.edge?.type === 'MEMBER_OF' && c.edge.from.id === nodeIds.group(A.id, 'Helpdesk'))).toBe(
        true,
      );
      expect(cmds.some((c) => c.edge?.type === 'ADMIN_TO' && c.edge.to.id === assetId(A.id, 'theshire:FILESRV'))).toBe(
        true,
      );
      expect(cmds.some((c) => c.node?.id === amy && c.node.properties.privileged === true)).toBe(true);
      expect(cmds.some((c) => c.node?.id === amy && c.node.properties.privileged === false)).toBe(false);
      // Accounts that were only looked up are not sent again, so the import resets nothing the worker learned.
      const seeded = identityId(A.id, 'S-1-5-21-3786818125-2382361537-3207726629-1104');
      expect(cmds.some((c) => c.node?.id === seeded)).toBe(false);
    });
  });

  it('changes nothing when the same export is sent twice', async () => {
    const count = () =>
      withTenant(app, A.id, async (tx) => [
        await tx.identity.count(),
        await tx.identityAlias.count(),
        await tx.asset.count(),
        await tx.ipAssignment.count(),
        await tx.group.count(),
        await tx.groupMembership.count(),
        await tx.localAdmin.count(),
      ]);
    const before = await count();
    expect((await call('POST', '/v1/directory/import', 'admin', export1)).status).toBe(200);
    expect(await count()).toEqual(before);
  });

  it('imports scanner findings without letting a tenant change the shared CVE catalog', async () => {
    const r = await call('POST', '/v1/vulnerabilities/import', 'admin', {
      vulnerabilities: [
        {
          asset: 'FILESRV',
          cve: CVE,
          title: 'Test file service RCE',
          cvss: 9.8,
          remote: true,
          observed_at: '2020-09-01T00:00:00Z',
        },
        {
          asset: 'theshire:MORDORDC',
          cve: 'CVE-2020-1472',
          title: 'renamed by a tenant',
          cvss: 1,
          observed_at: '2020-09-01T00:00:00Z',
        },
        { asset: 'NO-SUCH-HOST', cve: CVE, title: 'x', cvss: 5, observed_at: '2020-09-01T00:00:00Z' },
      ],
    });
    expect(r.status).toBe(200);
    expect(r.json).toMatchObject({ vulnerabilities: 2, skipped: [`${CVE}: unknown asset NO-SUCH-HOST`] });
    const zerologon = await system.vulnerability.findUnique({ where: { cve: 'CVE-2020-1472' } });
    expect(zerologon?.title).not.toBe('renamed by a tenant');
    expect(zerologon?.cvss).toBe(10);

    const host = assetId(A.id, 'theshire:FILESRV');
    const list = await call('GET', `/v1/assets/${host}/vulnerabilities`, 'analyst');
    expect(list.status).toBe(200);
    expect(list.json.items).toEqual([
      expect.objectContaining({ cve: CVE, cvss: 9.8, remote: true, remediated_at: null }),
    ]);
    // Another tenant sees nothing of it.
    expect((await call('GET', `/v1/assets/${host}/vulnerabilities`, 'otherAdmin')).json.items).toEqual([]);
  });

  it('keeps imports to admins and refuses malformed exports', async () => {
    expect((await call('POST', '/v1/directory/import', 'analyst', export1)).status).toBe(403);
    expect((await call('POST', '/v1/vulnerabilities/import', 'analyst', { vulnerabilities: [] })).status).toBe(403);
    expect(
      (await call('POST', '/v1/directory/import', 'admin', { identities: [{ sam: 'x', password: 'y' }] })).status,
    ).toBe(400);
    expect(
      (
        await call('POST', '/v1/vulnerabilities/import', 'admin', {
          vulnerabilities: [
            { asset: 'FILESRV', cve: 'not-a-cve', title: 'x', cvss: 5, observed_at: '2020-01-01T00:00:00Z' },
          ],
        })
      ).status,
    ).toBe(400);
  });
});
