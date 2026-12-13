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
import { createClients, importDirectory, type DirectoryInput, type PrismaClient } from '@tracea/db';
import { loadRootEnv } from './env.js';
import { idFor, PLAYBOOKS_V1, type GraphReferenceFile } from '@tracea/domain';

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
  // An empty SEED_PASSWORD (as Docker Compose passes when it is unset) counts as unset.
  const password = opts.password || randomBytes(12).toString('base64url');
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

    // Reference data with the same deterministic ids the resolver and the graph use, written by the same code as the
    // directory import API. The reference part of the graph goes through the outbox the worker reads, once.
    const already = await db.outboxEvent.count({
      where: { tenantId: t.id, destination: 'graph', aggregateType: 'reference' },
    });
    const r = await importDirectory(db, db, t.id, ref as DirectoryInput, {
      source: 'reference',
      issuedAt: new Date().toISOString(),
      graph: !already,
    });
    if (r.skipped.length) log(`${t.slug}: skipped ${r.skipped.join('; ')}`);
    if (!already) log(`${t.slug}: ${r.identities} identities, ${r.assets} assets, ${r.graph_commands} graph commands`);
  }

  return printed;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  loadRootEnv();
  const { system } = createClients();
  await seed(system, { password: process.env.SEED_PASSWORD });
  await system.$disconnect();
}
