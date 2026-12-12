import cytoscape, { type Core } from 'cytoscape';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useData } from '../../hooks';
import { Safe, fmtTime, plain } from '../../text';
import type { ReplayView } from '../../types';
import { Empty, ErrorLine } from '../../components/ui';
import { graphStyle, themeColor } from './Graph';

const SPEEDS = [
  { label: '0.5×', ms: 1600 },
  { label: '1×', ms: 800 },
  { label: '2×', ms: 400 },
  { label: '4×', ms: 200 },
];

/**
 * Attack Time Machine: plays the incident back. The whole graph is laid out once so nodes keep their place,
 * then each step shows only what had been seen by that moment, with the newest edges highlighted.
 */
export function TimeMachineTab({ id }: { id: string }) {
  const [potential, setPotential] = useState(false);
  const { data, error } = useData<ReplayView>(`/v1/incidents/${id}/replay?potential=${potential}`);
  const [step, setStep] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const last = (data?.moments.length ?? 1) - 1;

  useEffect(() => {
    setStep(0);
    setPlaying(false);
  }, [data]);

  useEffect(() => {
    if (!playing) return;
    if (step >= last) {
      setPlaying(false);
      return;
    }
    const t = setTimeout(() => setStep((s) => Math.min(s + 1, last)), SPEEDS[speed]!.ms);
    return () => clearTimeout(t);
  }, [playing, step, last, speed]);

  const moment = data?.moments[step];
  return (
    <>
      <div className="filters">
        <label className="small">
          <input type="checkbox" checked={potential} onChange={(e) => setPotential(e.target.checked)} /> Include
          potential paths
        </label>
        <span className="legend small">
          <span className="dot fresh" /> new in this step <span className="dot bg" /> known before the incident
        </span>
      </div>
      <ErrorLine error={error} />
      {data && !data.moments.length && <Empty>Nothing to replay for this incident yet.</Empty>}
      {data && data.moments.length > 0 && (
        <>
          <div className="tm-controls">
            <button
              type="button"
              onClick={() => {
                if (step >= last) setStep(0);
                setPlaying((p) => !p);
              }}
            >
              {playing ? 'Pause' : step >= last ? 'Replay' : 'Play'}
            </button>
            <button type="button" disabled={step === 0} onClick={() => setStep((s) => Math.max(0, s - 1))}>
              Back
            </button>
            <button type="button" disabled={step >= last} onClick={() => setStep((s) => Math.min(last, s + 1))}>
              Next
            </button>
            <input
              type="range"
              aria-label="Moment"
              min={0}
              max={last}
              value={step}
              onChange={(e) => {
                setPlaying(false);
                setStep(Number(e.target.value));
              }}
            />
            <select aria-label="Speed" value={speed} onChange={(e) => setSpeed(Number(e.target.value))}>
              {SPEEDS.map((s, i) => (
                <option key={s.label} value={i}>
                  {s.label}
                </option>
              ))}
            </select>
            <span className="small" data-testid="tm-position">
              Step {step + 1} of {last + 1} · {moment && fmtTime(moment.at)}
            </span>
          </div>
          {moment && (
            <div className="tm-totals small" data-testid="tm-totals">
              <span>
                <b>{moment.totals.events}</b> events
              </span>
              <span>
                <b>{moment.totals.hosts}</b> hosts
              </span>
              <span>
                <b>{moment.totals.techniques}</b> techniques
              </span>
              <span>
                <b>{moment.totals.nodes}</b> graph nodes
              </span>
              <span>
                <b>{moment.totals.edges}</b> links
              </span>
            </div>
          )}
          <div className="graph-wrap">
            <ReplayGraph data={data} step={step} />
            <aside className="inspector">
              <h4>What happened in this step</h4>
              {moment && !moment.events.length && (
                <p className="muted small">No events in this step: the graph learned new links only.</p>
              )}
              <ul className="tm-events">
                {moment?.events.map((e) => (
                  <li key={e.id} className={e.role === 'trigger' ? 'trigger' : ''}>
                    <span className="muted small">{fmtTime(e.time)}</span>
                    {e.host && (
                      <span className="small">
                        {' '}
                        · <Safe text={e.host} />
                      </span>
                    )}
                    <div>
                      <Safe text={e.summary} />
                    </div>
                    {e.techniques.length > 0 && <div className="small muted">{e.techniques.join(', ')}</div>}
                  </li>
                ))}
              </ul>
            </aside>
          </div>
        </>
      )}
    </>
  );
}

function ReplayGraph({ data, step }: { data: ReplayView; step: number }) {
  const ref = useRef<HTMLDivElement>(null);
  const cy = useRef<Core | null>(null);
  // Moment at which each edge and node first shows; background ones show from the start.
  const firstAt = useMemo(() => {
    const edges = new Map<string, number>();
    const nodes = new Map<string, number>();
    for (const id of data.background_edges) edges.set(id, -1);
    for (const id of data.background_nodes) nodes.set(id, -1);
    for (const m of data.moments) {
      for (const id of m.new_edges) if (!edges.has(id)) edges.set(id, m.index);
      for (const id of m.new_nodes) if (!nodes.has(id)) nodes.set(id, m.index);
    }
    return { edges, nodes };
  }, [data]);

  useEffect(() => {
    if (!ref.current) return;
    const ids = new Set(data.nodes.map((n) => n.id));
    cy.current = cytoscape({
      container: ref.current,
      elements: [
        ...data.nodes.map((n) => ({
          data: { id: n.id, label: `${n.label}\n${plain(n.name).slice(0, 40)}`, kind: n.label },
          classes: [n.crown_jewel ? 'cj' : '', n.in_incident ? 'inc' : ''].join(' '),
        })),
        ...data.edges
          .filter((e) => ids.has(e.source) && ids.has(e.target))
          .map((e) => ({
            data: { id: e.id, source: e.source, target: e.target, label: e.type },
            classes: e.evidence_class,
          })),
      ],
      style: [
        ...graphStyle(),
        { selector: '.tm-hidden', style: { display: 'none' } },
        { selector: '.tm-bg', style: { opacity: 0.35 } },
        {
          selector: 'edge.tm-fresh',
          style: { width: 4, 'line-color': themeColor('--critical'), 'target-arrow-color': themeColor('--critical') },
        },
        { selector: 'node.tm-fresh', style: { 'border-width': 4, 'border-color': themeColor('--critical') } },
      ] as cytoscape.StylesheetJson,
      layout: {
        name: 'cose',
        animate: false,
        nodeRepulsion: () => 9000,
        idealEdgeLength: () => 90,
      } as cytoscape.LayoutOptions,
      wheelSensitivity: 0.3,
    });
    return () => cy.current?.destroy();
  }, [data]);

  useEffect(() => {
    const c = cy.current;
    if (!c) return;
    const lastStep = data.moments.length - 1;
    c.batch(() => {
      c.elements().forEach((el) => {
        const map = el.isNode() ? firstAt.nodes : firstAt.edges;
        // A node with no timed link (an incident entity on its own) shows on the last step.
        const at = map.get(el.id()) ?? (el.isNode() ? lastStep : Infinity);
        el.toggleClass('tm-hidden', at > step);
        el.toggleClass('tm-bg', at === -1);
        el.toggleClass('tm-fresh', at === step);
      });
    });
  }, [step, data, firstAt]);

  return <div ref={ref} className="cy" data-testid="replay-graph" />;
}
