/**
 * Mock mode (FE-02): with VITE_MOCK=1 the console answers every /v1 call from recorded.json, a recording of a real
 * APT29 day 1 run made by apps/api/scripts/record-mock.ts. Any tenant, email and password signs in as the recorded
 * demo analyst. Reads come from the recording; writes answer 403 because the demo is read-only.
 */
type Recording = { recorded_at: string; tenant: string; responses: Record<string, unknown> };
type Incident = { status?: string; severity?: string; title?: string; number?: number };

let recording: Promise<Recording> | null = null;
const load = () => (recording ??= import('./recorded.json').then((m) => m.default as unknown as Recording));

const json = (status: number, body: unknown) =>
  new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
const tokens = { access_token: 'demo-access', refresh_token: 'demo-refresh', token_type: 'Bearer', expires_in: 3600 };
const OPEN = new Set(['new', 'triaged', 'investigating', 'contained']);

/** The incident list with filters the recording does not hold: filter the recorded list in the browser. */
function filteredIncidents(rec: Recording, q: URLSearchParams): unknown {
  const base = rec.responses['/v1/incidents?limit=100'] as { items: Incident[] } | undefined;
  if (!base) return undefined;
  const status = q.get('status')?.split(',');
  const severity = q.get('severity')?.split(',');
  const text = q.get('q')?.toLowerCase();
  const items = base.items.filter(
    (i) =>
      (q.get('open') !== 'true' || OPEN.has(i.status ?? '')) &&
      (!status || status.includes(i.status ?? '')) &&
      (!severity || severity.includes(i.severity ?? '')) &&
      (!text || `${i.number ?? ''} ${i.title ?? ''}`.toLowerCase().includes(text)),
  );
  return { ...base, items };
}

export async function mockFetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
  const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url, 'http://mock');
  const method = (init.method ?? 'GET').toUpperCase();
  const path = url.pathname;
  const rec = await load();
  const me = rec.responses['/v1/auth/me'] as { id: string; displayName: string; role: string } | undefined;

  if (path === '/v1/auth/login' || path === '/v1/auth/refresh')
    return json(200, { ...tokens, user: me && { id: me.id, name: me.displayName, role: me.role, tenant: rec.tenant } });
  if (path === '/v1/auth/logout') return json(204, null);
  if (method !== 'GET')
    return json(403, { code: 'read_only_demo', message: 'This is a read-only demo; changes are not saved.' });

  const key = path + url.search;
  if (key in rec.responses) return json(200, rec.responses[key]);
  if (path === '/v1/incidents') {
    const list = filteredIncidents(rec, url.searchParams);
    if (list) return json(200, list);
  }
  const prefix = Object.keys(rec.responses).find((k) => k.split('?')[0] === path);
  if (prefix) return json(200, rec.responses[prefix]);
  return json(404, { code: 'not_in_demo', message: 'This view is not part of the demo recording.' });
}
