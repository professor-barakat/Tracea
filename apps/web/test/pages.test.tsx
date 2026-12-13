import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ActionRow } from '../src/components/ActionRow';
import { IncidentsPage } from '../src/pages/Incidents';
import { AiTab } from '../src/pages/incident/Ai';
import { SessionContext } from '../src/session';
import type { ResponseAction, Role } from '../src/types';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const withSession = (role: Role, ui: React.ReactNode) => (
  <SessionContext.Provider value={{ user: { id: 'u1', name: 'Test', role, tenant: 'dmevals' }, signOut: () => {} }}>
    <MemoryRouter>{ui}</MemoryRouter>
  </SessionContext.Provider>
);

function mockFetch(routes: Record<string, unknown>) {
  const calls: { url: string; init?: RequestInit }[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      const key = Object.keys(routes).find((k) => url.startsWith(k));
      return new Response(JSON.stringify(key ? routes[key] : {}), { status: key ? 200 : 404 });
    }),
  );
  return calls;
}

const action = (over: Partial<ResponseAction> = {}): ResponseAction => ({
  id: 'a1',
  incident_id: 'i1',
  playbook_id: 'PB_CONTAIN_HOST@1',
  action_type: 'isolate_host',
  target: { type: 'asset', id: 'h1', label: 'NEWYORK' },
  risk_level: 'high',
  mode: 'approval_required',
  mode_reason: 'the target is a crown jewel',
  status: 'awaiting_approval',
  reason: 'Contain the domain controller',
  proposed_by: 'system',
  created_at: new Date().toISOString(),
  expires_at: null,
  approvals: [],
  result: null,
  can_roll_back: false,
  history: [],
  ...over,
});

describe('incident list', () => {
  it('shows incidents with a visible tag for hidden direction characters', async () => {
    const calls = mockFetch({
      '/v1/incidents': {
        items: [
          {
            id: 'i1',
            number: 7,
            title: 'Malicious file \u202Ecod.3aka3.scr opened on SCRANTON',
            status: 'new',
            severity: 'critical',
            risk_score: 70,
            confidence: 0.9,
            first_seen: new Date().toISOString(),
            last_seen: new Date().toISOString(),
            tactics: [],
            techniques: ['T1036.002', 'T1003.001'],
            assignee: null,
            events: 42,
            entities: 7,
            awaiting_approval: 2,
            version: 1,
          },
        ],
        next_cursor: null,
      },
    });
    render(withSession('analyst', <IncidentsPage />));
    await screen.findByText('2 to approve');
    expect(screen.getByText('RLO')).toBeTruthy();
    expect(screen.getByRole('link').getAttribute('href')).toBe('/incidents/i1');
    expect(calls[0]!.url).toContain('open=true');
  });
});

describe('action row', () => {
  it('lets an analyst approve, and sends the decision', async () => {
    const calls = mockFetch({ '/v1/actions/a1/decision': { ok: true } });
    const changed = vi.fn();
    render(withSession('analyst', <ActionRow a={action()} onChanged={changed} />));
    fireEvent.click(screen.getByText('Approve and run'));
    await waitFor(() => expect(changed).toHaveBeenCalled());
    expect(JSON.parse(String(calls[0]!.init!.body))).toEqual({ decision: 'approve' });
  });
  it('requires a reason to reject', () => {
    mockFetch({});
    render(withSession('analyst', <ActionRow a={action()} onChanged={() => {}} />));
    fireEvent.click(screen.getByText('Reject'));
    expect((screen.getByText('Confirm') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByPlaceholderText(/Why reject/), { target: { value: 'not malicious' } });
    expect((screen.getByText('Confirm') as HTMLButtonElement).disabled).toBe(false);
  });
  it('shows no buttons to a viewer', () => {
    mockFetch({});
    render(withSession('viewer', <ActionRow a={action()} onChanged={() => {}} />));
    expect(screen.queryByText('Approve and run')).toBeNull();
  });
  it('offers rollback only when the action allows it', () => {
    mockFetch({});
    render(
      withSession(
        'analyst',
        <ActionRow a={action({ status: 'succeeded', can_roll_back: true })} onChanged={() => {}} />,
      ),
    );
    expect(screen.getByText('Roll back')).toBeTruthy();
    expect(screen.queryByText('Approve and run')).toBeNull();
  });
});

describe('AI analysis tab', () => {
  it('shows the cited story, the recommendations with their action status, and what grounding removed', async () => {
    const calls = mockFetch({
      '/v1/incidents/i1/ai/analyze': { queued: true },
      '/v1/incidents/i1/ai': {
        configured: true,
        analysis: {
          provider: 'rules',
          model: 'rules-v1',
          prompt_version: 'analyze-v1',
          created_at: new Date().toISOString(),
          latency_ms: 4,
          grounded: false,
          grounding: {
            grounded: false,
            checked: 3,
            dropped: [{ item: 'narrative[1]', why: 'cites nothing' }],
            notes: [],
          },
          summary: { text: 'pbeesly opened cod.\u202escr', citations: ['e1'] },
          narrative: [{ text: 'LSASS memory was read', citations: ['e2aaaaaaaa'] }],
          recommendations: [
            {
              action_type: 'reset_password',
              target_id: 'u1',
              target_label: 'DMEVALS\\pbeesly',
              reason: 'credentials were dumped',
              citations: ['e2'],
              urgency: 'now',
            },
          ],
        },
        actions: [{ id: 'a9', action_type: 'reset_password', target_id: 'u1', status: 'succeeded' }],
      },
    });
    render(withSession('analyst', <AiTab id="i1" />));
    await screen.findByText('LSASS memory was read');
    expect(screen.getByText('[e2aaaaaa]')).toBeTruthy();
    expect(screen.getByText('RLO')).toBeTruthy(); // the hidden override is shown, not obeyed
    expect(screen.getByText('succeeded')).toBeTruthy();
    expect(screen.getByText(/cites nothing/)).toBeTruthy();
    fireEvent.click(screen.getByText('Run again'));
    await waitFor(() =>
      expect(calls.some((c) => c.url.endsWith('/ai/analyze') && c.init?.method === 'POST')).toBe(true),
    );
  });

  it('hides the run button from viewers', async () => {
    mockFetch({ '/v1/incidents/i1/ai': { configured: true, analysis: null } });
    render(withSession('viewer', <AiTab id="i1" />));
    await screen.findByText('No analysis yet.');
    expect(screen.queryByText('Analyse now')).toBeNull();
  });
});

describe('empty incident list', () => {
  const overview = (over: Record<string, unknown>) => ({
    events: { total: 0, waiting: 0, normalized: 0, failed: 0, last_received_at: null },
    pipeline_pending: 0,
    incidents: { total: 0, open: 0 },
    ...over,
  });

  it('explains how to load data when nothing has arrived', async () => {
    mockFetch({ '/v1/incidents': { items: [] }, '/v1/overview': overview({}) });
    render(withSession('admin', <IncidentsPage />));
    expect(await screen.findByText('No events have reached TRACEA yet')).toBeTruthy();
    expect(screen.getByText('Settings')).toBeTruthy();
  });

  it('says the worker is not running when events wait for long', async () => {
    const old = new Date(Date.now() - 30 * 60_000).toISOString();
    mockFetch({
      '/v1/incidents': { items: [] },
      '/v1/overview': overview({
        events: { total: 500, waiting: 500, normalized: 0, failed: 0, last_received_at: old },
        pipeline_pending: 1,
      }),
    });
    render(withSession('viewer', <IncidentsPage />));
    expect(await screen.findByText('Events are waiting, but nothing is processing them')).toBeTruthy();
  });

  it('offers to clear the filters when they hide incidents', async () => {
    const calls = mockFetch({
      '/v1/incidents': { items: [] },
      '/v1/overview': overview({ incidents: { total: 3, open: 0 } }),
    });
    render(withSession('viewer', <IncidentsPage />));
    fireEvent.click(await screen.findByText('Show all incidents'));
    await waitFor(() => expect(calls.some((c) => c.url === '/v1/incidents?limit=100')).toBe(true));
  });
});
