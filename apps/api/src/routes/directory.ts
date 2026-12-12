import type { FastifyInstance } from 'fastify';
import { audit, importDirectory, withTenant, type DirectoryInput } from '@tracea/db';
import type { Deps } from '../context.js';
import { requireUser, user } from '../plugins.js';

/**
 * Directory import (BE-22) and vulnerability import (BE-24). Both take the shape of datasets/reference/<tenant>.json,
 * so an AD export (for example from a BloodHound or PowerShell collector) or a scanner report only has to be turned
 * into that JSON. Every row is an upsert on a stable id: sending the same export twice changes nothing.
 */
const s = { type: 'string', minLength: 1, maxLength: 512 } as const;
const ns = { type: ['string', 'null'], maxLength: 512 } as const;
const time = { type: 'string', format: 'date-time' } as const;
const ntime = { anyOf: [time, { type: 'null' }] } as const;
const list = (item: object, max = 20000) => ({ type: 'array', maxItems: max, items: item }) as const;
const obj = (required: string[], properties: Record<string, unknown>) =>
  ({ type: 'object', additionalProperties: false, required, properties }) as const;
const provenance = { type: 'string', enum: ['observed', 'inferred', 'potential', 'synthetic'] } as const;

const vulnerability = obj(['asset', 'cve', 'title', 'cvss', 'observed_at'], {
  asset: s,
  cve: { type: 'string', pattern: '^(CVE|cve)-\\d{4}-\\d{4,}$' },
  title: s,
  cvss: { type: 'number', minimum: 0, maximum: 10 },
  remote: { type: 'boolean' },
  exploited: { type: 'boolean' },
  observed_at: time,
  remediated_at: ntime,
  provenance,
  evidence: s,
});

const directory = obj([], {
  identities: list(
    obj(['sam'], {
      sid: ns,
      domain: ns,
      sam: s,
      kind: { type: 'string', enum: ['user', 'computer', 'service', 'builtin'] },
      display_name: ns,
      upn: ns,
      disabled: { type: 'boolean' },
      aliases: list(s, 50),
      provenance,
    }),
  ),
  assets: list(
    obj(['hostname'], {
      asset_key: s,
      hostname: s,
      fqdn: ns,
      os: ns,
      role: ns,
      criticality: { type: 'string', enum: ['info', 'low', 'medium', 'high', 'critical'] },
      zone: ns,
      owner: ns,
      provenance,
    }),
  ),
  ip_assignments: list(
    obj(['ip', 'asset', 'valid_from'], { ip: s, asset: s, valid_from: time, valid_to: ntime, provenance }),
  ),
  groups: list(
    obj(['name', 'members'], {
      name: s,
      sid: ns,
      domain: ns,
      privileged: { type: 'boolean' },
      admin_to: { anyOf: [{ const: 'all_domain_assets' }, list(s, 5000)] },
      members: list(
        obj(['member', 'valid_from'], { member: s, valid_from: time, valid_to: ntime, provenance, evidence: s }),
      ),
    }),
    5000,
  ),
  local_admins: list(obj(['principal', 'asset'], { principal: s, asset: s, provenance })),
  network_reachability: list(
    obj(['from_zone', 'to_zone', 'ports'], {
      from_zone: s,
      to_zone: s,
      ports: { anyOf: [{ const: 'any' }, list({ type: 'integer', minimum: 0, maximum: 65535 }, 1000)] },
      provenance,
    }),
    1000,
  ),
  vulnerabilities: list(vulnerability),
});

export function directoryRoutes(f: FastifyInstance, d: Deps) {
  const run = async (
    req: { ip: string; id: string },
    tenantId: string,
    userId: string | null,
    body: DirectoryInput,
    action: string,
  ) =>
    withTenant(
      d.app,
      tenantId,
      async (tx) => {
        // The CVE catalog is shared by every tenant; only the owner role may add to it, and nothing a tenant sends can
        // change an entry that is already there.
        const result = await importDirectory(tx, d.system, tenantId, body, {
          source: action === 'directory.import' ? 'ad_import' : 'scanner',
          issuedAt: new Date().toISOString(),
        });
        await audit(tx, tenantId, {
          actorType: 'user',
          actorId: userId,
          action,
          targetType: 'tenant',
          targetId: tenantId,
          details: { ...result, skipped: result.skipped.slice(0, 50), skipped_total: result.skipped.length },
          ip: req.ip,
          requestId: req.id,
        });
        return result;
      },
      { timeout: 120_000 },
    );

  f.post(
    '/v1/directory/import',
    { preHandler: requireUser('admin'), schema: { body: directory }, bodyLimit: 32 * 1024 * 1024 },
    async (req) => {
      const p = user(req);
      return run(req, p.tenantId, p.userId, req.body as DirectoryInput, 'directory.import');
    },
  );

  f.post(
    '/v1/vulnerabilities/import',
    {
      preHandler: requireUser('admin'),
      schema: { body: obj(['vulnerabilities'], { vulnerabilities: list(vulnerability) }) },
      bodyLimit: 16 * 1024 * 1024,
    },
    async (req) => {
      const p = user(req);
      return run(req, p.tenantId, p.userId, req.body as DirectoryInput, 'vulnerabilities.import');
    },
  );

  // What the tenant knows about one host's vulnerabilities, newest first.
  f.get(
    '/v1/assets/:id/vulnerabilities',
    {
      preHandler: requireUser('viewer'),
      schema: {
        params: obj(['id'], { id: { type: 'string', format: 'uuid' } }),
      },
    },
    async (req) => {
      const p = user(req);
      const { id } = req.params as { id: string };
      return withTenant(d.app, p.tenantId, async (tx) => {
        const rows = await tx.assetVulnerability.findMany({
          where: { tenantId: p.tenantId, assetId: id },
          include: { vulnerability: true },
          orderBy: { detectedAt: 'desc' },
        });
        return {
          items: rows.map((r) => ({
            cve: r.vulnerability.cve,
            title: r.vulnerability.title,
            cvss: r.vulnerability.cvss,
            remote: r.vulnerability.remote,
            exploited: r.vulnerability.exploited,
            detected_at: r.detectedAt.toISOString(),
            remediated_at: r.remediatedAt?.toISOString() ?? null,
            source: r.source,
          })),
        };
      });
    },
  );
}
