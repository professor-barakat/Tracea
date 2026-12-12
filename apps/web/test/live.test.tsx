/**
 * Renders the real pages against a running API with real data (APT29 day 1 replayed into dmevals).
 * Opt-in: TRACEA_UI_E2E_URL=http://localhost:3000 TRACEA_UI_E2E_PASSWORD=... pnpm --filter @tracea/web test
 */
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { login } from '../src/api';
import { IncidentPage } from '../src/pages/Incident';
import { IncidentsPage } from '../src/pages/Incidents';
import { SettingsPage } from '../src/pages/Settings';
import { SessionContext } from '../src/session';
import type { SessionUser } from '../src/types';

const BASE = process.env.TRACEA_UI_E2E_URL;
const PASSWORD = process.env.TRACEA_UI_E2E_PASSWORD;

describe.skipIf(!BASE || !PASSWORD)('pages against a live API', () => {
  let user: SessionUser;
  const realFetch = globalThis.fetch;
  beforeAll(async () => {
    globalThis.fetch = ((url: string, init?: RequestInit) =>
      realFetch(url.startsWith('/') ? `${BASE}${url}` : url, init)) as typeof fetch;
    user = await login('dmevals', 'admin@dmevals.local', PASSWORD!);
  });
  afterAll(() => {
    globalThis.fetch = realFetch;
    cleanup();
  });
  const at = (path: string, el: React.ReactNode, route = '*') => (
    <SessionContext.Provider value={{ user, signOut: () => {} }}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path={route} element={el} />
        </Routes>
      </MemoryRouter>
    </SessionContext.Provider>
  );

  let id = '';
  it('lists the APT29 incident', async () => {
    render(at('/incidents', <IncidentsPage />));
    const link = await screen.findByRole('link', {}, { timeout: 10000 });
    id = link.getAttribute('href')!.split('/').pop()!;
    expect(link.textContent).toMatch(/SCRANTON|pbeesly/);
    cleanup();
  });
  it('explains the incident: rules, risk factors, entities', async () => {
    render(at(`/incidents/${id}`, <IncidentPage />, '/incidents/:id/*'));
    await screen.findByText('What happened', {}, { timeout: 10000 });
    expect(screen.getAllByText(/^R\d_/).length).toBeGreaterThan(0);
    expect(screen.getByText(/Why risk \d+/)).toBeTruthy();
    expect(screen.getAllByText('SCRANTON').length).toBeGreaterThan(0);
    expect(document.body.textContent).not.toContain('‮');
    cleanup();
  });
  it('shows the timeline and opens an event', async () => {
    render(at(`/incidents/${id}/timeline`, <IncidentPage />, '/incidents/:id/*'));
    const rows = await screen.findAllByRole('row', {}, { timeout: 10000 });
    expect(rows.length).toBeGreaterThan(10);
    expect(screen.getAllByText('RLO').length).toBeGreaterThan(0);
    fireEvent.click(rows[1]!);
    await waitFor(() => expect(document.querySelector('tr.doc pre')?.textContent).toContain('"category"'));
    expect(document.querySelector('tr.doc pre')!.textContent).not.toContain('‮');
    cleanup();
  });
  it('shows the AI analysis with cited steps and its recommendations', async () => {
    render(at(`/incidents/${id}/ai`, <IncidentPage />, '/incidents/:id/*'));
    await screen.findByText('Summary', {}, { timeout: 10000 });
    expect(document.querySelectorAll('ol.narrative li').length).toBeGreaterThan(0);
    expect(screen.getByText(/Recommended actions/)).toBeTruthy();
    expect(document.body.textContent).not.toContain('\u202e');
    cleanup();
  });
  it('shows paths and blast radius, with and without what-if', async () => {
    render(at(`/incidents/${id}/analysis`, <IncidentPage />, '/incidents/:id/*'));
    await screen.findByText('Blast radius', {}, { timeout: 10000 });
    const before = document.querySelector('.stats')!.textContent;
    fireEvent.click(screen.getByLabelText(/What if/));
    await waitFor(() => expect(screen.getByText(/Paths to crown jewels/)).toBeTruthy());
    expect(before).toMatch(/assets/);
    cleanup();
  });
  it('shows the automatic actions', async () => {
    render(at(`/incidents/${id}/response`, <IncidentPage />, '/incidents/:id/*'));
    const card = (await screen.findByText('Response actions', {}, { timeout: 10000 })).closest('section')!;
    await waitFor(() => expect(within(card).getAllByText(/succeeded|awaiting approval/i).length).toBeGreaterThan(0));
    cleanup();
  });
  it('loads the response policy for an admin', async () => {
    render(at('/settings', <SettingsPage />));
    await screen.findByText('Save policy', {}, { timeout: 10000 });
    expect(screen.getByText(/Kill switch/)).toBeTruthy();
    cleanup();
  });
});
