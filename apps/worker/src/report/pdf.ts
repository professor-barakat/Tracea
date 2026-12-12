import PDFDocument from 'pdfkit';

/** Everything the incident report shows. Gathered by the report stage, rendered here. */
export interface ReportData {
  tenant: string;
  generatedAt: string;
  trigger: string;
  incident: {
    id: string;
    number: number;
    title: string;
    status: string;
    severity: string;
    riskScore: number | null;
    confidence: number;
    firstSeen: string;
    lastSeen: string;
    tactics: string[];
    techniques: string[];
  };
  entities: { type: string; name: string; role: string }[];
  risk: { score: number; model: string; factors: { name: string; contribution: number; reason: string }[] } | null;
  ai: { provider: string; model: string; summary: string | null; narrative: string[] } | null;
  timeline: { time: string; host: string | null; summary: string; techniques: string[]; trigger: boolean }[];
  timelineTotal: number;
  graph: {
    nodes: { id: string; label: string; name: string; inIncident: boolean; crownJewel: boolean }[];
    edges: { source: string; target: string; type: string; evidenceClass: string }[];
  };
  prediction: { targets: { name: string; likelihood: number; why: string }[]; techniques: string[] } | null;
  actions: {
    type: string;
    target: string;
    status: string;
    mode: string;
    risk: string;
    proposedBy: string;
    reason: string;
    approvals: string[];
    at: string;
  }[];
  transitions: { from: string; to: string; by: string; reason: string | null; at: string }[];
  notes: { author: string; body: string; at: string }[];
  audit: { at: string; actor: string; action: string; detail: string }[];
  auditChainValid: boolean | null;
}

/**
 * The built-in PDF fonts only cover Latin-1. Hidden direction characters (an attacker trick, U+202E) are made
 * visible as [U+202E]; anything else outside Latin-1 becomes '?'. Text in the report is data from logs, never
 * markup, so nothing in it is interpreted.
 */
export function pdfText(s: string | null | undefined): string {
  if (!s) return '';
  return s
    .replace(/[‎‏‪-‮⁦-⁩]/g, (c) => `[U+${c.charCodeAt(0).toString(16).toUpperCase()}]`)
    .replace(/[‘’]/g, "'")
    .replace(/[“”]/g, '"')
    .replace(/[–—]/g, '-')
    .replace(/→/g, '->')
    .replace(/…/g, '...')
    .replace(/[^\t\n\r\x20-\x7e\xa0-\xff]/g, '?');
}

const COLORS = {
  text: '#1d2330',
  muted: '#5b6475',
  line: '#d5d9e0',
  accent: '#2f6fed',
  critical: '#d0263a',
  high: '#e8590c',
  medium: '#c99400',
  low: '#2b8a3e',
  info: '#5b6475',
  OBSERVED: '#1d2330',
  INFERRED: '#2f6fed',
  POTENTIAL: '#e8590c',
  UNKNOWN: '#9aa1ad',
};
const sevColor = (s: string) => (COLORS as Record<string, string>)[s] ?? COLORS.muted;
const day = (iso: string) => iso.replace('T', ' ').replace(/\.\d+Z$|Z$/, ' UTC');

export async function renderIncidentReport(r: ReportData): Promise<{ pdf: Buffer; pages: number }> {
  const doc = new PDFDocument({
    size: 'A4',
    margins: { top: 56, bottom: 56, left: 50, right: 50 },
    bufferPages: true,
    info: {
      Title: pdfText(`TRACEA incident #${r.incident.number}: ${r.incident.title}`),
      Author: 'TRACEA',
      Subject: 'Incident report',
      CreationDate: new Date(r.generatedAt),
    },
  });
  const chunks: Buffer[] = [];
  doc.on('data', (c: Buffer) => chunks.push(c));
  const done = new Promise<Buffer>((resolve) => doc.on('end', () => resolve(Buffer.concat(chunks))));
  const W = doc.page.width - 100;

  const h1 = (t: string) => doc.font('Helvetica-Bold').fontSize(18).fillColor(COLORS.text).text(pdfText(t));
  const h2 = (t: string) => {
    if (doc.y > doc.page.height - 140) doc.addPage();
    doc.moveDown(0.8);
    doc.font('Helvetica-Bold').fontSize(13).fillColor(COLORS.accent).text(pdfText(t));
    const y = doc.y + 2;
    doc
      .moveTo(50, y)
      .lineTo(50 + W, y)
      .lineWidth(0.5)
      .strokeColor(COLORS.line)
      .stroke();
    doc.moveDown(0.5);
  };
  const p = (t: string, o: { color?: string; size?: number; bold?: boolean } = {}) =>
    doc
      .font(o.bold ? 'Helvetica-Bold' : 'Helvetica')
      .fontSize(o.size ?? 9.5)
      .fillColor(o.color ?? COLORS.text)
      .text(pdfText(t), { width: W });
  const kv = (pairs: [string, string][]) => {
    for (const [k, v] of pairs) {
      doc.font('Helvetica-Bold').fontSize(9.5).fillColor(COLORS.muted).text(`${k}: `, { continued: true });
      doc.font('Helvetica').fillColor(COLORS.text).text(pdfText(v), { width: W });
    }
  };
  const bullet = (t: string, color = COLORS.text) => {
    doc
      .font('Helvetica')
      .fontSize(9)
      .fillColor(color)
      .text(`- ${pdfText(t)}`, { width: W, indent: 6 });
  };

  // ---- Cover
  doc.font('Helvetica-Bold').fontSize(10).fillColor(COLORS.accent).text('TRACEA  |  INCIDENT REPORT');
  doc.moveDown(0.4);
  h1(`#${r.incident.number}  ${r.incident.title}`);
  doc.moveDown(0.3);
  doc
    .font('Helvetica-Bold')
    .fontSize(10)
    .fillColor(sevColor(r.incident.severity))
    .text(`${r.incident.severity.toUpperCase()}`, { continued: true })
    .fillColor(COLORS.muted)
    .font('Helvetica')
    .text(
      `   status ${r.incident.status}   risk ${r.incident.riskScore ?? '-'} / 100   confidence ${Math.round(
        r.incident.confidence * 100,
      )}%`,
    );
  doc.moveDown(0.6);
  kv([
    ['Tenant', r.tenant],
    ['Incident id', r.incident.id],
    ['Activity', `${day(r.incident.firstSeen)}  to  ${day(r.incident.lastSeen)}`],
    [
      'Report',
      `${day(r.generatedAt)}, written ${r.trigger === 'manual' ? 'on request' : `when the incident became ${r.trigger}`}`,
    ],
    ['Tactics', r.incident.tactics.join(', ') || '-'],
    ['Techniques', r.incident.techniques.join(', ') || '-'],
  ]);

  // ---- Summary
  h2('Summary');
  if (r.ai?.summary) {
    p(r.ai.summary);
    p(`Written by the AI analysis (${r.ai.provider}, ${r.ai.model}); every claim cites events in the timeline.`, {
      color: COLORS.muted,
      size: 8,
    });
  } else {
    p(
      `${r.timelineTotal} events grouped into this incident across ${r.entities.filter((e) => e.type === 'asset').length} hosts and ${
        r.entities.filter((e) => e.type === 'identity').length
      } accounts. No AI analysis was stored for this incident.`,
    );
  }
  if (r.entities.length) {
    doc.moveDown(0.4);
    p('Entities', { bold: true });
    for (const e of r.entities.slice(0, 20)) bullet(`${e.type}: ${e.name} (${e.role})`);
  }

  // ---- Risk
  if (r.risk) {
    h2(`Risk ${r.risk.score} / 100`);
    p(`Model ${r.risk.model}. Each factor's contribution adds up to the score.`, { color: COLORS.muted, size: 8 });
    for (const f of r.risk.factors.filter((f) => f.contribution > 0).slice(0, 12))
      bullet(`${f.name} +${f.contribution}: ${f.reason}`);
  }

  // ---- Narrative
  if (r.ai?.narrative.length) {
    h2('What happened');
    r.ai.narrative.slice(0, 15).forEach((s, i) => p(`${i + 1}. ${s}`));
  }

  // ---- Graph
  h2('Attack graph');
  drawGraph(doc, r.graph, W);

  // ---- Prediction
  if (r.prediction && (r.prediction.targets.length || r.prediction.techniques.length)) {
    h2('Likely next step');
    for (const t of r.prediction.targets.slice(0, 5))
      bullet(`${t.name} (${Math.round(t.likelihood * 100)}%): ${t.why}`);
    if (r.prediction.techniques.length) p(`Techniques that usually follow: ${r.prediction.techniques.join(', ')}`);
  }

  // ---- Timeline
  h2(`Timeline (${r.timeline.length} of ${r.timelineTotal} events, detections first)`);
  for (const e of r.timeline) {
    if (doc.y > doc.page.height - 80) doc.addPage();
    doc
      .font('Helvetica')
      .fontSize(8)
      .fillColor(e.trigger ? COLORS.critical : COLORS.muted)
      .text(
        `${day(e.time)}${e.host ? `  ${pdfText(e.host)}` : ''}${e.techniques.length ? `  [${e.techniques.join(', ')}]` : ''}`,
      );
    doc.font('Helvetica').fontSize(9).fillColor(COLORS.text).text(pdfText(e.summary), { width: W, indent: 8 });
  }

  // ---- Actions
  h2(`Response actions (${r.actions.length})`);
  if (!r.actions.length) p('No response action was taken.', { color: COLORS.muted });
  for (const a of r.actions) {
    if (doc.y > doc.page.height - 90) doc.addPage();
    doc
      .font('Helvetica-Bold')
      .fontSize(9.5)
      .fillColor(a.status === 'succeeded' ? COLORS.low : a.status === 'awaiting_approval' ? COLORS.high : COLORS.text)
      .text(`${a.type.replace(/_/g, ' ')}  ${pdfText(a.target)}  -  ${a.status.replace(/_/g, ' ')}`);
    p(`${a.reason}`, { size: 8.5 });
    p(
      `risk ${a.risk}, ${a.mode.replace(/_/g, ' ')}, proposed by ${a.proposedBy}, ${day(a.at)}${
        a.approvals.length ? `; ${a.approvals.join('; ')}` : ''
      }`,
      { color: COLORS.muted, size: 8 },
    );
  }

  // ---- Workflow and notes
  if (r.transitions.length || r.notes.length) {
    h2('Workflow and notes');
    for (const t of r.transitions)
      bullet(`${day(t.at)}  ${t.from} -> ${t.to} by ${t.by}${t.reason ? `: ${t.reason}` : ''}`);
    for (const n of r.notes) bullet(`${day(n.at)}  note by ${n.author}: ${n.body}`);
  }

  // ---- Audit
  h2('Audit trail');
  p(
    r.auditChainValid === null
      ? 'Audit chain not checked.'
      : r.auditChainValid
        ? 'The tenant audit chain verified intact when this report was written (each entry hashes the one before).'
        : 'WARNING: the tenant audit chain did not verify when this report was written.',
    { color: r.auditChainValid === false ? COLORS.critical : COLORS.muted, size: 8 },
  );
  for (const a of r.audit) {
    if (doc.y > doc.page.height - 70) doc.addPage();
    doc
      .font('Helvetica')
      .fontSize(8)
      .fillColor(COLORS.muted)
      .text(`${day(a.at)}  ${pdfText(a.actor)}  `, { continued: true })
      .fillColor(COLORS.text)
      .text(`${pdfText(a.action)}${a.detail ? `  ${pdfText(a.detail)}` : ''}`, { width: W });
  }

  // ---- Footer on every page
  const range = doc.bufferedPageRange();
  for (let i = range.start; i < range.start + range.count; i++) {
    doc.switchToPage(i);
    const bottom = doc.page.margins.bottom;
    doc.page.margins.bottom = 0;
    doc
      .font('Helvetica')
      .fontSize(7.5)
      .fillColor(COLORS.muted)
      .text(
        pdfText(`TRACEA incident #${r.incident.number}  |  ${day(r.generatedAt)}  |  page ${i + 1} of ${range.count}`),
        50,
        doc.page.height - 36,
        { width: W, align: 'center', lineBreak: false },
      );
    doc.page.margins.bottom = bottom;
  }
  const pages = range.count;
  doc.end();
  return { pdf: await done, pages };
}

/** A small circular layout: incident entities in the middle ring, their neighbours around them. */
function drawGraph(doc: PDFKit.PDFDocument, g: ReportData['graph'], W: number) {
  const nodes = [...g.nodes]
    .sort((a, b) => Number(b.inIncident) - Number(a.inIncident) || Number(b.crownJewel) - Number(a.crownJewel))
    .slice(0, 24);
  if (!nodes.length) {
    doc.font('Helvetica').fontSize(9).fillColor(COLORS.muted).text('No graph data for this incident.');
    return;
  }
  const H = 300;
  if (doc.y + H > doc.page.height - 70) doc.addPage();
  const top = doc.y;
  const cx = 50 + W / 2;
  const cy = top + H / 2;
  const inner = nodes.filter((n) => n.inIncident);
  const outer = nodes.filter((n) => !n.inIncident);
  const pos = new Map<string, [number, number]>();
  const ring = (list: typeof nodes, rx: number, ry: number, offset: number) =>
    list.forEach((n, i) => {
      const a = offset + (2 * Math.PI * i) / Math.max(1, list.length);
      pos.set(n.id, [cx + rx * Math.cos(a), cy + ry * Math.sin(a)]);
    });
  if (inner.length === 1) pos.set(inner[0]!.id, [cx, cy]);
  else ring(inner, W * 0.18, H * 0.2, -Math.PI / 2);
  ring(outer, W * 0.42, H * 0.42, -Math.PI / 2 + 0.3);

  for (const e of g.edges) {
    const a = pos.get(e.source);
    const b = pos.get(e.target);
    if (!a || !b) continue;
    doc.save();
    doc.moveTo(a[0], a[1]).lineTo(b[0], b[1]).lineWidth(0.8);
    if (e.evidenceClass === 'INFERRED') doc.dash(3, { space: 2 });
    if (e.evidenceClass === 'POTENTIAL') doc.dash(1, { space: 2 });
    doc.strokeColor((COLORS as Record<string, string>)[e.evidenceClass] ?? COLORS.muted).stroke();
    doc.undash().restore();
  }
  for (const n of nodes) {
    const [x, y] = pos.get(n.id)!;
    doc.save();
    doc.circle(x, y, n.inIncident ? 7 : 5);
    doc.fillColor(n.inIncident ? COLORS.accent : '#aab3c2').fill();
    if (n.crownJewel) doc.circle(x, y, 9).lineWidth(1.5).strokeColor(COLORS.critical).stroke();
    doc.restore();
    doc
      .font('Helvetica')
      .fontSize(6.5)
      .fillColor(COLORS.text)
      .text(pdfText(`${n.name}`).slice(0, 26), x - 45, y + 9, { width: 90, align: 'center', lineBreak: false });
  }
  doc.y = top + H + 6;
  doc.x = 50;
  doc
    .font('Helvetica')
    .fontSize(7.5)
    .fillColor(COLORS.muted)
    .text(
      `Blue: incident entities. Red ring: crown jewel. Solid line: observed, dashed: inferred, dotted: potential. ${
        g.nodes.length > nodes.length ? `Showing ${nodes.length} of ${g.nodes.length} nodes.` : ''
      }`,
      { width: W },
    );
}
