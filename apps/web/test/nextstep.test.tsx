import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { NextStepTab } from '../src/pages/incident/NextStep';
import type { PredictionView } from '../src/types';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const view: PredictionView = {
  version: 'next-step-v1',
  foothold: [{ id: 's', name: 'SCRANTON', label: 'Asset', crown_jewel: false }],
  targets: [
    {
      id: 'dc',
      label: 'Asset',
      name: 'NEWYORK',
      likelihood: 0.95,
      crown_jewel: true,
      names: ['SCRANTON', 'NEWYORK'],
      hops: [{ via: 'CONNECTED_TO', evidence_class: 'OBSERVED', confidence: 1, derivation: null }],
      why: 'SCRANTON → NEWYORK',
    },
  ],
  techniques: [
    {
      technique_id: 'T1003.001',
      name: 'LSASS Memory',
      tactic: 'credential-access',
      likelihood: 0.44,
      because: ['T1021'],
    },
  ],
  next_tactics: ['collection'],
  preemptive: [],
  actions: [
    {
      id: 'a1',
      action_type: 'isolate_host',
      target: 'SCRANTON',
      status: 'succeeded',
      mode: 'auto',
      risk_level: 'medium',
      reason: 'Pre-empt the next step: the attacker could move from this host to NEWYORK next (95%)',
      created_at: '2026-12-12T08:00:00Z',
    },
  ],
};

describe('next-step prediction tab', () => {
  it('shows the likely next host, technique and the action already taken', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(JSON.stringify(view), { status: 200 })),
    );
    render(
      <MemoryRouter>
        <NextStepTab id="i1" />
      </MemoryRouter>,
    );
    const target = await screen.findByTestId('predicted-target');
    expect(target.textContent).toContain('NEWYORK');
    expect(target.textContent).toContain('95%');
    expect(target.textContent).toContain('crown jewel');
    expect(screen.getByTestId('predicted-technique').textContent).toContain('usually follows T1021');
    expect(screen.getByTestId('preemptive-action').textContent).toContain('isolate host');
  });
});
