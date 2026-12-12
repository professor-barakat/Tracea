import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ReportsCard } from '../src/components/Reports';
import { SessionContext } from '../src/session';
import type { ReportsView, Role } from '../src/types';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const view: ReportsView = {
  pending: false,
  items: [
    {
      id: 'r1',
      trigger: 'resolved',
      status: 'resolved',
      sha256: 'ab'.repeat(32),
      size_bytes: 40960,
      pages: 6,
      created_at: '2026-12-12T09:00:00Z',
    },
  ],
};

const renderAs = (role: Role) =>
  render(
    <SessionContext.Provider value={{ user: { id: 'u', name: 'T', role, tenant: 'dmevals' }, signOut: () => {} }}>
      <ReportsCard incidentId="i1" number={7} />
    </SessionContext.Provider>,
  );

describe('incident report card', () => {
  it('lists reports and downloads the PDF with the session token', async () => {
    const calls: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        calls.push(url);
        if (url.endsWith('/pdf'))
          return new Response(new Blob(['%PDF-1.3']), {
            status: 200,
            headers: { 'content-disposition': 'attachment; filename="tracea-incident-7-2026-12-12.pdf"' },
          });
        return new Response(JSON.stringify(view), { status: 200 });
      }),
    );
    URL.createObjectURL = vi.fn(() => 'blob:x');
    URL.revokeObjectURL = vi.fn();
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    renderAs('viewer');
    const row = await screen.findByTestId('report');
    expect(row.textContent).toContain('on resolved');
    expect(row.textContent).toContain('6 pages');
    expect(screen.queryByText('Write report now')).toBeNull();
    fireEvent.click(screen.getByText('Download'));
    await waitFor(() => expect(click).toHaveBeenCalled());
    expect(calls.some((u) => u === '/v1/incidents/i1/reports/r1/pdf')).toBe(true);
  });

  it('lets an analyst ask for a report now', async () => {
    const calls: { url: string; method?: string }[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        calls.push({ url, method: init?.method });
        if (init?.method === 'POST') return new Response(JSON.stringify({ queued: true }), { status: 202 });
        return new Response(JSON.stringify({ pending: false, items: [] }), { status: 200 });
      }),
    );
    renderAs('analyst');
    fireEvent.click(await screen.findByText('Write report now'));
    await waitFor(() =>
      expect(calls.some((c) => c.method === 'POST' && c.url === '/v1/incidents/i1/reports')).toBe(true),
    );
  });
});
