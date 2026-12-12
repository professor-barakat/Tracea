/**
 * Seed (DB-07): the two lab tenants with their reference data, users for every role, one data source and
 * API key per tenant, the playbook catalogue, and the reference part of the graph. Idempotent: ids are derived
 * from names, rows are upserted, and passwords/keys are only created when missing.
 *
 *   SEED_PASSWORD=... pnpm db:seed          # same password for the four demo users
 *
 * Without SEED_PASSWORD a random one is generated and printed once. API keys are printed once; only their
 * hashes are stored.
 */
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import argon2 from 'argon2';
import { createClients, type Prisma, type PrismaClient } from '@tracea/db';
import {
  assetId,
  deriveFromReference,
  identityId,
  idFor,
  nodeIds,
  PLAYBOOKS_V1,
  type GraphReferenceFile,
} from '@tracea/domain';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
export const TENANTS = [
  {
    slug: 'dmevals',
    id: '11111111-1111-4111-8111-111111111111',
    name: 'DMEVALS (APT29 lab)',
    timezone: 'America/New_York',
    source: 'windows-dmevals',
  },
  {
    slug: 'theshire',
    id: '33333333-3333-4333-8333-333333333333',
    name: 'THESHIRE (atomic lab)',
    timezone: 'UTC',
    source: 'windows-theshire',
  },
] as const;
const ROLES = ['admin', 'soc_manager', 'analyst', 'viewer'] as const;

const hash = (s: string) => argon2.hash(s, { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 });
const CRIT = new Set(['info', 'low', 'medium', 'high', 'critical']);

export interface TenantDef {
  slug: string;
  id: string;
  name: string;
  timezone: string;
  source: string;
  /** Reference file name under datasets/reference (defaults to the slug). */
  reference?: string;
}

export async function seed(db: PrismaClient, opts: { password?: string; log?: (s: string) => void } = {}) {
  const log = opts.log ?? ((s: string) => process.stdout.write(s + '\n'));
  const password = opts.password ?? randomBytes(12).toString('base64url');
  const printed: string[] = [];
  for (const t of TENANTS) printed.push(...(await seedTenant(db, t, password, log)));
  for (const p of PLAYBOOKS_V1) {
    const data = {
      version: p.version,
      name: p.name,
      description: p.description,
      triggers: { code: 'packages/domain/src/response/playbooks.ts' },
      steps: p.steps.map((s) => ({ action_type: s.action, why: s.why })),
    };
    await db.playbook.upsert({ where: { id: p.id }, create: { id: p.id, ...data }, update: data });
  }
  if (printed.length) {
    log(`Users created (password ${opts.password ? 'from SEED_PASSWORD' : `generated: ${password}`}):`);
    for (const p of printed) log(`  ${p}`);
  }
}

/** One tenant: users, source + API key, reference data and its graph commands. Returns created user lines. */
export async function seedTenant(
  db: PrismaClient,
  t: TenantDef,
  password: string,
  log: (s: string) => void = () => {},
): Promise<string[]> {
  const printed: string[] = [];
  {
    const ref = JSON.parse(
      readFileSync(join(root, 'datasets', 'reference', `${t.reference ?? t.slug}.json`), 'utf8'),
    ) as GraphReferenceFile & {
      assets: (GraphReferenceFile['assets'][number] & { os?: string; owner?: string; provenance?: string })[];
      identities: (GraphReferenceFile['identities'][number] & { display_name?: string; provenance?: string })[];
    };
    await db.tenant.upsert({
      where: { id: t.id },
      create: { id: t.id, slug: t.slug, name: t.name, timezone: t.timezone },
      update: { name: t.name },
    });

    for (const r of ROLES) {
      const email = `${r.replace('_', '.')}@${t.slug}.local`;
      const id = idFor('user', t.id, email);
      const exists = await db.user.findUnique({ where: { id } });
      if (!exists) {
        await db.user.create({
          data: {
            id,
            tenantId: t.id,
            email,
            displayName: `${r} (${t.slug})`,
            role: r,
            passwordHash: await hash(password),
          },
        });
        printed.push(`${t.slug}  ${email}`);
      }
    }

    const sourceId = idFor('source', t.id, t.source);
    await db.dataSource.upsert({
      where: { id: sourceId },
      create: {
        id: sourceId,
        tenantId: t.id,
        name: t.source,
        sourceType: 'edr',
        vendor: 'otrf',
        product: 'windows+sysmon (nxlog)',
        normalizer: 'auto',
        timezone: t.timezone,
      },
      update: {},
    });
    if (!(await db.apiKey.findFirst({ where: { sourceId, revokedAt: null } }))) {
      const prefix = randomBytes(6).toString('base64url').slice(0, 8);
      const key = `trk_${prefix}_${randomBytes(32).toString('base64url')}`;
      await db.apiKey.create({ data: { tenantId: t.id, sourceId, prefix, keyHash: await hash(key) } });
      log(`API key for ${t.slug}/${t.source} (shown once): ${key}`);
    }

    // Reference data with the same deterministic ids the resolver and the graph use.
    for (const i of ref.identities) {
      const id = identityId(t.id, i.sid ?? `${i.domain ?? ''}\\${i.sam}`);
      const data = {
        tenantId: t.id,
        kind: i.kind,
        sid: i.sid,
        domain: i.domain,
        name: i.sam,
        displayName: i.display_name ?? null,
        source: i.provenance === 'synthetic' ? 'analyst' : 'ad_import',
      };
      await db.identity.upsert({ where: { id }, create: { id, ...data }, update: data });
      for (const alias of new Set(
        [...(i.aliases ?? []), i.domain ? `${i.domain}\\${i.sam}` : i.sam, i.sam].map((a) => a.toLowerCase()),
      ))
        await db.identityAlias.upsert({
          where: { tenantId_alias_identityId: { tenantId: t.id, alias, identityId: id } },
          create: { tenantId: t.id, identityId: id, alias, source: 'reference' },
          update: {},
        });
    }
    for (const a of ref.assets) {
      const id = assetId(t.id, a.asset_key);
      const data = {
        tenantId: t.id,
        hostname: a.hostname,
        fqdn: a.fqdn,
        os: a.os ?? null,
        role: a.role ?? null,
        criticality: (CRIT.has(a.criticality ?? '') ? a.criticality : 'medium') as 'medium',
        zone: a.zone ?? null,
        owner: a.owner ?? null,
        source: 'reference',
      };
      await db.asset.upsert({ where: { id }, create: { id, ...data }, update: data });
    }
    for (const r of ref.ip_assignments) {
      const id = idFor('ip-assignment', t.id, r.asset, r.ip, r.valid_from);
      const data = {
        tenantId: t.id,
        assetId: assetId(t.id, r.asset),
        ip: r.ip,
        validFrom: new Date(r.valid_from),
        validUntil: r.valid_to ? new Date(r.valid_to) : null,
        source: 'reference',
      };
      await db.ipAssignment.upsert({ where: { id }, create: { id, ...data }, update: data });
    }
    for (const n of ref.network_reachability ?? []) {
      const ports = n.ports === 'any' ? [] : n.ports;
      await db.networkReachability.upsert({
        where: { tenantId_fromZone_toZone: { tenantId: t.id, fromZone: n.from_zone, toZone: n.to_zone } },
        create: { tenantId: t.id, fromZone: n.from_zone, toZone: n.to_zone, ports, source: n.provenance },
        update: { ports },
      });
    }
    for (const v of ref.vulnerabilities ?? []) {
      const vuln = await db.vulnerability.upsert({
        where: { cve: v.cve },
        create: { cve: v.cve, title: v.title, cvss: v.cvss },
        update: {},
      });
      const aid = assetId(t.id, v.asset);
      await db.assetVulnerability.upsert({
        where: { tenantId_assetId_vulnerabilityId: { tenantId: t.id, assetId: aid, vulnerabilityId: vuln.id } },
        create: {
          tenantId: t.id,
          assetId: aid,
          vulnerabilityId: vuln.id,
          detectedAt: new Date(v.observed_at),
          source: v.provenance,
        },
        update: {},
      });
    }
    for (const g of ref.groups ?? []) {
      const gid = nodeIds.group(t.id, g.name);
      await db.group.upsert({
        where: { id: gid },
        create: { id: gid, tenantId: t.id, sid: g.sid, name: g.name, privileged: g.privileged ?? false },
        update: {},
      });
      for (const m of g.members) {
        const mid = idFor('membership', t.id, g.name, m.member, m.valid_from);
        const ident = ref.identities.find(
          (i) => `${i.domain ?? ''}\\${i.sam}`.toLowerCase() === m.member.toLowerCase(),
        );
        if (!ident) continue;
        const data = {
          tenantId: t.id,
          groupId: gid,
          identityId: identityId(t.id, ident.sid ?? `${ident.domain ?? ''}\\${ident.sam}`),
          evidence: (m.provenance === 'observed'
            ? 'OBSERVED'
            : m.provenance === 'inferred'
              ? 'INFERRED'
              : 'POTENTIAL') as 'OBSERVED',
          source: 'reference',
          validFrom: new Date(m.valid_from),
          validUntil: m.valid_to ? new Date(m.valid_to) : null,
        };
        await db.groupMembership.upsert({ where: { id: mid }, create: { id: mid, ...data }, update: data });
      }
    }

    // Reference part of the graph, through the same outbox the worker reads.
    const already = await db.outboxEvent.count({
      where: { tenantId: t.id, destination: 'graph', aggregateType: 'reference' },
    });
    if (!already) {
      const cmds = deriveFromReference(t.id, ref, new Date().toISOString());
      await db.outboxEvent.createMany({
        data: cmds.map((c) => ({
          tenantId: t.id,
          destination: 'graph' as const,
          aggregateType: 'reference',
          aggregateId: t.slug,
          payload: c as unknown as Prisma.InputJsonValue,
        })),
      });
      log(`${t.slug}: ${ref.identities.length} identities, ${ref.assets.length} assets, ${cmds.length} graph commands`);
    }
  }

  return printed;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const { system } = createClients();
  await seed(system, { password: process.env.SEED_PASSWORD });
  await system.$disconnect();
}
