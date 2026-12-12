import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ReplayView } from '../src/types';

// Cytoscape needs a canvas, which jsdom has not got: record which elements each step shows instead.
const shown = new Map<string, boolean>();
vi.mock('cytoscape', () => {
  const make = (opts: { elements: { data: { id: string } }[] }) => {
    const els = opts.elements.map((e) => {
      const classes = new Set<string>();
      return {
        id: () => e.data.id,
        isNode: () => !('source' in e.data),
        toggleClass: (c: string, on: boolean) => {
          if (on) classes.add(c);
          else classes.delete(c);
          if (c === 'tm-hidden') shown.set(e.data.id, !on);
        },
      };
    });
    return { on: () => {}, destroy: () => {}, batch: (f: () => void) => f(), elements: () => els };
  };
  return { default: make };
});

const { TimeMachineTab } = await import('../src/pages/incident/TimeMachine');

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const node = (id: string, name: string) => ({
  id,
  label: 'Asset',
  name,
  props: {},
  crown_jewel: false,
  in_incident: true,
});
const edge = (id: string, source: string, target: string) => ({
  id,
  type: 'AUTHENTICATED_TO',
  source,
  target,
  evidence_class: 'OBSERVED' as const,
  confidence: 1,
  first_seen: '',
  last_seen: '',
  evidence_refs: [],
});

const replay: ReplayView = {
  nodes: [node('A', 'WS1'), node('B', 'WS2'), node('C', 'NEWYORK')],
  edges: [edge('ab', 'A', 'B'), edge('bc', 'B', 'C')],
  truncated: false,
  start: '2026-12-12T07:00:00Z',
  end: '2026-12-12T07:10:00Z',
  bucket_ms: 0,
  background_edges: [],
  background_nodes: [],
  moments: [
    {
      index: 0,
      at: '2026-12-12T07:01:00Z',
      new_edges: ['ab'],
      new_nodes: ['A', 'B'],
      events: [
        { id: 'x1', time: '2026-12-12T07:01:00Z', summary: 'powershell on WS1', host: 'WS1', techniques: ['T1059'] },
      ],
      totals: { nodes: 2, edges: 1, events: 1, hosts: 1, techniques: 1 },
    },
    {
      index: 1,
      at: '2026-12-12T07:05:00Z',
      new_edges: ['bc'],
      new_nodes: ['C'],
      events: [
        { id: 'x2', time: '2026-12-12T07:05:00Z', summary: 'logon to NEWYORK', host: 'NEWYORK', techniques: [] },
      ],
      totals: { nodes: 3, edges: 2, events: 2, hosts: 2, techniques: 1 },
    },
  ],
};

describe('attack time machine', () => {
  it('shows only what was seen by each step and moves with the controls', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(JSON.stringify(replay), { status: 200 })),
    );
    render(
      <MemoryRouter>
        <TimeMachineTab id="i1" />
      </MemoryRouter>,
    );
    await screen.findByText(/powershell on WS1/);
    expect(screen.getByTestId('tm-position').textContent).toContain('Step 1 of 2');
    await waitFor(() => expect(shown.get('C')).toBe(false));
    expect(shown.get('A')).toBe(true);
    expect(shown.get('bc')).toBe(false);

    fireEvent.click(screen.getByText('Next'));
    await screen.findByText(/logon to NEWYORK/);
    expect(screen.getByTestId('tm-totals').textContent).toContain('2 hosts');
    await waitFor(() => expect(shown.get('C')).toBe(true));
    expect(shown.get('bc')).toBe(true);

    fireEvent.change(screen.getByLabelText('Moment'), { target: { value: '0' } });
    await waitFor(() => expect(shown.get('C')).toBe(false));
    await act(async () => {});
  });
});
