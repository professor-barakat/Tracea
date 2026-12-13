/**
 * Demo loader: the first time the stack starts, put the APT29 day 1 attack into the console so it is not empty.
 *
 *   docker compose --profile app up -d     runs this once as the `demo` service, after the API is healthy
 *   pnpm demo                              the same outside Docker, any shell (API on TRACEA_API_URL, default :3000)
 *
 * It seeds the demo tenants if they are missing, then replays the dataset through the public ingestion API with a
 * short-lived key that it revokes at the end. A tenant that already has events is left alone, so restarts add
 * nothing. Set DEMO_DATA=off to skip it.
 */
import { randomBytes } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import argon2 from 'argon2';
import { createClients } from '@tracea/db';
import { loadRootEnv } from './env.js';
import { replay } from './replay.js';
import { seed } from './seed.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const log = (s: string) => process.stdout.write(`[demo] ${s}\n`);

export async function loadDemo(env: NodeJS.ProcessEnv = process.env): Promise<'skipped' | 'already' | 'loaded'> {
  if ((env.DEMO_DATA ?? 'on').toLowerCase() === 'off') {
    log('DEMO_DATA=off, nothing to do');
    return 'skipped';
  }
  const slug = env.DEMO_TENANT ?? 'dmevals';
  const file = join(root, env.DEMO_FILE ?? 'datasets/curated/apt29-day1/windows.jsonl.gz');
  const url = env.TRACEA_API_URL ?? 'http://localhost:3000';
  const { system } = createClients();
  try {
    if (!(await system.tenant.findUnique({ where: { slug } }))) {
      log(`tenant ${slug} not found, seeding the demo tenants first`);
      await seed(system, { password: env.SEED_PASSWORD || undefined, log });
    }
    const tenant = await system.tenant.findUniqueOrThrow({ where: { slug } });
    const events = await system.rawEvent.count({ where: { tenantId: tenant.id } });
    if (events > 0) {
      log(`${slug} already has ${events} events, leaving it as it is`);
      return 'already';
    }
    const source = await system.dataSource.findFirstOrThrow({
      where: { tenantId: tenant.id },
      orderBy: { createdAt: 'asc' },
    });
    const prefix = randomBytes(6).toString('base64url').slice(0, 8);
    const key = `trk_${prefix}_${randomBytes(32).toString('base64url')}`;
    const keyHash = await argon2.hash(key, { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 });
    const row = await system.apiKey.create({ data: { tenantId: tenant.id, sourceId: source.id, prefix, keyHash } });
    try {
      log(`replaying ${file.slice(root.length + 1)} into ${slug} through ${url}`);
      let last = '';
      const r = await replay({ file, key, url, rebaseTo: 'now', progress: (l) => (last = l) });
      log(last || `${r.sent} sent`);
      log('done; the worker builds the incidents over the next minute or two');
    } finally {
      await system.apiKey.update({ where: { id: row.id }, data: { revokedAt: new Date() } });
    }
    return 'loaded';
  } finally {
    await system.$disconnect();
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  loadRootEnv();
  try {
    await loadDemo();
  } catch (e) {
    process.stderr.write(`[demo] failed: ${(e as Error).message}\n`);
    process.exit(1);
  }
}
