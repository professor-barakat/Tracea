import { describe, expect, it } from 'vitest';
import { pdfText, renderIncidentReport, type ReportData } from '../src/report/pdf.js';

const sample = (n: number): ReportData => ({
  tenant: 'DM Evals',
  generatedAt: '2026-12-12T09:00:00.000Z',
  trigger: 'resolved',
  incident: {
    id: '4828a6b8-a8b5-5832-a37f-a2a0dffa83ac',
    number: 1,
    title: 'Malicious file opened by DMEVALS\\pbeesly on SCRANTON',
    status: 'resolved',
    severity: 'critical',
    riskScore: 82,
    confidence: 0.9,
    firstSeen: '2026-12-12T07:44:12.000Z',
    lastSeen: '2026-12-12T08:06:51.000Z',
    tactics: ['execution', 'credential-access'],
    techniques: ['T1204.002', 'T1003.001'],
  },
  entities: [{ type: 'asset', name: 'SCRANTON', role: 'host' }],
  risk: { score: 82, model: 'risk-v1', factors: [{ name: 'severity', contribution: 20, reason: 'critical rule' }] },
  ai: { provider: 'rules', model: 'rules-v1', summary: 'The user opened a lure.', narrative: ['Lure opened.'] },
  timeline: Array.from({ length: n }, (_, i) => ({
    time: '2026-12-12T07:44:12.000Z',
    host: 'SCRANTON',
    summary: i === 0 ? 'process cod.3aka3.scr with ‮ in its name' : `event ${i}`,
    techniques: ['T1059.001'],
    trigger: i < 3,
  })),
  timelineTotal: n,
  graph: {
    nodes: [
      { id: 'a', label: 'Asset', name: 'SCRANTON', inIncident: true, crownJewel: false },
      { id: 'b', label: 'Asset', name: 'NEWYORK', inIncident: false, crownJewel: true },
      { id: 'c', label: 'Identity', name: 'pbeesly', inIncident: true, crownJewel: false },
    ],
    edges: [
      { source: 'a', target: 'b', type: 'CONNECTED_TO', evidenceClass: 'OBSERVED' },
      { source: 'c', target: 'b', type: 'ADMIN_TO', evidenceClass: 'INFERRED' },
    ],
  },
  prediction: {
    targets: [{ name: 'NEWYORK', likelihood: 0.9, why: 'SCRANTON -> NEWYORK' }],
    techniques: ['T1550.002'],
  },
  actions: [
    {
      type: 'isolate_host',
      target: 'NEWYORK',
      status: 'awaiting_approval',
      mode: 'approval_required',
      risk: 'critical',
      proposedBy: 'system',
      reason: 'contain the domain controller',
      approvals: [],
      at: '2026-12-12T08:00:00.000Z',
    },
  ],
  transitions: [{ from: 'new', to: 'resolved', by: 'Analyst', reason: 'contained', at: '2026-12-12T08:30:00.000Z' }],
  notes: [],
  audit: [{ at: '2026-12-12T08:30:00.000Z', actor: 'Analyst', action: 'incident.transition', detail: 'resolved' }],
  auditChainValid: true,
});

describe('incident report PDF', () => {
  it('writes a valid multi-page PDF', async () => {
    const { pdf, pages } = await renderIncidentReport(sample(120));
    expect(pdf.subarray(0, 5).toString()).toBe('%PDF-');
    expect(pdf.subarray(-6).toString()).toContain('%%EOF');
    expect(pages).toBeGreaterThan(2);
  });

  it('makes hidden direction characters visible and keeps the text Latin-1', () => {
    expect(pdfText('cod.‮scr')).toBe('cod.[U+202E]scr');
    expect(pdfText('a → b — c')).toBe('a -> b - c');
    expect(pdfText('مرحبا')).toBe('?????');
  });
});
