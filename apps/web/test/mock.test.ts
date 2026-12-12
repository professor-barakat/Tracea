import { describe, expect, it } from 'vitest';
import { mockFetch } from '../src/mock/server';

const get = async (path: string) => {
  const r = await mockFetch(path);
  return { status: r.status, body: (await r.json()) as Record<string, unknown> };
};

describe('mock mode (FE-02)', () => {
  it('signs anyone in as the recorded demo analyst', async () => {
    const r = await mockFetch('/v1/auth/login', { method: 'POST', body: '{}' });
    const b = (await r.json()) as { access_token: string; user: { role: string; tenant: string } };
    expect(r.status).toBe(200);
    expect(b.access_token).toBeTruthy();
    expect(b.user).toMatchObject({ role: 'analyst', tenant: 'demo' });
  });

  it('serves every incident view from the recording', async () => {
    const list = await get('/v1/incidents?limit=100&open=true');
    const items = list.body.items as { id: string }[];
    expect(items.length).toBeGreaterThan(0);
    const id = items[0]!.id;
    for (const tab of [
      '',
      '/timeline?limit=2000',
      '/graph?depth=2&potential=true',
      '/ai',
      '/prediction?potential=true',
    ])
      expect((await get(`/v1/incidents/${id}${tab}`)).status).toBe(200);
  });

  it('filters the incident list in the browser and refuses writes', async () => {
    const none = await get('/v1/incidents?limit=100&q=no-such-incident-anywhere');
    expect(none.body.items).toEqual([]);
    const w = await mockFetch('/v1/actions/x/approve', { method: 'POST', body: '{}' });
    expect(w.status).toBe(403);
    expect((await get('/v1/nowhere')).status).toBe(404);
  });
});
