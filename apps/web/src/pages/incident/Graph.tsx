import cytoscape, { type Core } from 'cytoscape';
import { useEffect, useRef, useState } from 'react';
import { useData } from '../../hooks';
import { Safe, plain } from '../../text';
import type { GraphEdge, GraphNode, Subgraph } from '../../types';
import { ClassBadge, EVIDENCE_HELP, ErrorLine } from '../../components/ui';

export const SHAPE: Record<string, string> = {
  Asset: 'round-rectangle',
  Identity: 'ellipse',
  Group: 'hexagon',
  Process: 'diamond',
  File: 'rectangle',
  IP: 'round-triangle',
  Domain: 'round-triangle',
  Incident: 'star',
};

export function GraphTab({ id }: { id: string }) {
  const [depth, setDepth] = useState(1);
  const [potential, setPotential] = useState(false);
  const { data, error } = useData<Subgraph>(`/v1/incidents/${id}/graph?depth=${depth}&potential=${potential}`);
  const [selected, setSelected] = useState<{ node?: GraphNode; edge?: GraphEdge } | null>(null);
  return (
    <>
      <div className="filters">
        <label className="small">
          Depth{' '}
          <select value={depth} onChange={(e) => setDepth(Number(e.target.value))}>
            <option value={1}>1 hop</option>
            <option value={2}>2 hops</option>
            <option value={3}>3 hops</option>
          </select>
        </label>
        <label className="small">
          <input type="checkbox" checked={potential} onChange={(e) => setPotential(e.target.checked)} /> Show potential
          paths (not observed)
        </label>
        <span className="legend small">
          <span className="ln OBSERVED" /> observed <span className="ln INFERRED" /> inferred{' '}
          <span className="ln POTENTIAL" /> potential <span className="dot cj" /> crown jewel{' '}
          <span className="dot inc" /> in incident
        </span>
      </div>
      <ErrorLine error={error} />
      {data?.truncated && <p className="muted small">Large neighbourhood: showing the first 300 nodes.</p>}
      <div className="graph-wrap">
        {data && <Cy graph={data} onSelect={setSelected} />}
        <aside className="inspector">
          {!selected && <p className="muted small">Click a node or edge to see where it came from.</p>}
          {selected?.node && (
            <>
              <h4>
                {selected.node.label}: <Safe text={selected.node.name} />
              </h4>
              {selected.node.crown_jewel && <span className="badge sev-critical">crown jewel</span>}
              <dl>
                {Object.entries(selected.node.props)
                  .filter(([k]) => k !== 'tenant_id')
                  .map(([k, v]) => (
                    <div key={k}>
                      <dt>{k}</dt>
                      <dd>
                        <Safe text={typeof v === 'string' ? v : JSON.stringify(v)} />
                      </dd>
                    </div>
                  ))}
              </dl>
            </>
          )}
          {selected?.edge && (
            <>
              <h4>{selected.edge.type}</h4>
              <ClassBadge value={selected.edge.evidence_class} />
              <p className="small muted">{EVIDENCE_HELP[selected.edge.evidence_class]}</p>
              <dl>
                <div>
                  <dt>confidence</dt>
                  <dd>{Math.round(selected.edge.confidence * 100)}%</dd>
                </div>
                {selected.edge.derivation && (
                  <div>
                    <dt>derived from</dt>
                    <dd>{selected.edge.derivation}</dd>
                  </div>
                )}
                {selected.edge.first_seen && (
                  <div>
                    <dt>seen</dt>
                    <dd>
                      {selected.edge.first_seen} → {selected.edge.last_seen}
                    </dd>
                  </div>
                )}
              </dl>
            </>
          )}
        </aside>
      </div>
    </>
  );
}

function Cy({ graph, onSelect }: { graph: Subgraph; onSelect: (s: { node?: GraphNode; edge?: GraphEdge }) => void }) {
  const ref = useRef<HTMLDivElement>(null);
  const cy = useRef<Core | null>(null);
  useEffect(() => {
    if (!ref.current) return;
    const nodes = new Map(graph.nodes.map((n) => [n.id, n]));
    const edges = new Map(graph.edges.map((e) => [e.id, e]));
    cy.current = cytoscape({
      container: ref.current,
      elements: [
        ...graph.nodes.map((n) => ({
          data: { id: n.id, label: `${n.label}\n${plain(n.name).slice(0, 40)}`, kind: n.label },
          classes: [n.crown_jewel ? 'cj' : '', n.in_incident ? 'inc' : ''].join(' '),
        })),
        ...graph.edges
          .filter((e) => nodes.has(e.source) && nodes.has(e.target))
          .map((e) => ({
            data: { id: e.id, source: e.source, target: e.target, label: e.type },
            classes: e.evidence_class,
          })),
      ],
      style: graphStyle(),
      layout: {
        name: 'cose',
        animate: false,
        nodeRepulsion: () => 9000,
        idealEdgeLength: () => 90,
      } as cytoscape.LayoutOptions,
      wheelSensitivity: 0.3,
    });
    cy.current.on('tap', 'node', (ev) => onSelect({ node: nodes.get(ev.target.id() as string) }));
    cy.current.on('tap', 'edge', (ev) => onSelect({ edge: edges.get(ev.target.id() as string) }));
    return () => cy.current?.destroy();
  }, [graph, onSelect]);
  return <div ref={ref} className="cy" data-testid="graph" />;
}

/** Colour from the theme's CSS variables, so the graph follows light and dark mode. */
export function themeColor(v: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(v).trim() || '#888';
}

/** Cytoscape style shared by the attack graph and the time machine. */
export function graphStyle(): cytoscape.StylesheetJson {
  const c = themeColor;
  return [
    {
      selector: 'node',
      style: {
        label: 'data(label)',
        'text-wrap': 'wrap',
        'font-size': 9,
        color: c('--text'),
        'text-valign': 'bottom',
        'text-margin-y': 4,
        'background-color': c('--node'),
        width: 26,
        height: 26,
        shape: ((el: cytoscape.NodeSingular) => SHAPE[el.data('kind') as string] ?? 'ellipse') as never,
      },
    },
    {
      selector: 'node.inc',
      style: { 'background-color': c('--accent'), 'border-width': 2, 'border-color': c('--text') },
    },
    { selector: 'node.cj', style: { 'border-width': 4, 'border-color': c('--critical') } },
    {
      selector: 'edge',
      style: {
        width: 1.5,
        'curve-style': 'bezier',
        'target-arrow-shape': 'triangle',
        'arrow-scale': 0.7,
        label: 'data(label)',
        'font-size': 7,
        color: c('--muted'),
        'line-color': c('--observed'),
        'target-arrow-color': c('--observed'),
      },
    },
    {
      selector: 'edge.INFERRED',
      style: { 'line-style': 'dashed', 'line-color': c('--inferred'), 'target-arrow-color': c('--inferred') },
    },
    {
      selector: 'edge.POTENTIAL',
      style: { 'line-style': 'dotted', 'line-color': c('--potential'), 'target-arrow-color': c('--potential') },
    },
    { selector: ':selected', style: { 'overlay-opacity': 0.25, 'overlay-color': c('--accent') } },
  ] as cytoscape.StylesheetJson;
}
