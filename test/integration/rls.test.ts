import { PrismaClient } from '@prisma/client';
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const ownerUrl = process.env.DATABASE_URL;
const appUrl = process.env.APP_DATABASE_URL;
const run = ownerUrl && appUrl ? describe : describe.skip;

run('row-level security', () => {
  const owner = new PrismaClient({ datasourceUrl: ownerUrl });
  const app = new PrismaClient({ datasourceUrl: appUrl });
  const a = randomUUID();
  const b = randomUUID();

  beforeAll(async () => {
    for (const [id, slug] of [
      [a, `rls-a-${a.slice(0, 8)}`],
      [b, `rls-b-${b.slice(0, 8)}`],
    ] as const) {
      await owner.tenant.create({ data: { id, slug, name: slug } });
      await owner.asset.create({ data: { tenantId: id, hostname: 'SAMEHOST' } });
    }
  });
  afterAll(async () => {
    await owner.asset.deleteMany({ where: { tenantId: { in: [a, b] } } });
    await owner.tenant.deleteMany({ where: { id: { in: [a, b] } } });
    await owner.$disconnect();
    await app.$disconnect();
  });

  const asTenant = <T>(
    tenant: string,
    fn: (tx: Omit<PrismaClient, '$connect' | '$disconnect' | '$on' | '$transaction' | '$extends'>) => Promise<T>,
  ) =>
    app.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.tenant_id', ${tenant}, true)`;
      return fn(tx);
    });

  it('sees nothing without a tenant', async () => {
    expect(await app.asset.count({ where: { hostname: 'SAMEHOST' } })).toBe(0);
  });
  it('sees only its own tenant', async () => {
    const rows = await asTenant(a, (tx) => tx.asset.findMany({ where: { hostname: 'SAMEHOST' } }));
    expect(rows.map((r) => r.tenantId)).toEqual([a]);
  });
  it('cannot write into another tenant', async () => {
    await expect(asTenant(a, (tx) => tx.asset.create({ data: { tenantId: b, hostname: 'X' } }))).rejects.toThrow();
  });
  it('audit_log is append-only', async () => {
    await owner.auditLog.create({ data: { tenantId: a, actorType: 'system', action: 'test', hash: 'h' } });
    await expect(owner.$executeRaw`UPDATE audit_log SET action = 'x' WHERE tenant_id = ${a}::uuid`).rejects.toThrow(
      /append-only/,
    );
  });
});
