/**
 * Attack Time Machine: turns an incident's subgraph and its events into an ordered list of moments, so a
 * viewer can rebuild the attack graph step by step. Pure function: the API feeds it the subgraph and the
 * incident's events, the console plays it back.
 */

export interface ReplayEdgeIn {
  id: string;
  source: string;
  target: string;
  first_seen: string;
}

export interface ReplayEventIn {
  id: string;
  time: string;
  summary: string;
  host: string | null;
  techniques: string[];
  role?: string;
}

export interface ReplayCounters {
  nodes: number;
  edges: number;
  events: number;
  hosts: number;
  techniques: number;
}

export interface ReplayMoment {
  index: number;
  /** Start of this moment (ISO). */
  at: string;
  /** Edges that appear for the first time in this moment. */
  new_edges: string[];
  /** Nodes that appear for the first time in this moment. */
  new_nodes: string[];
  events: { id: string; time: string; summary: string; host: string | null; techniques: string[]; role?: string }[];
  /** Totals seen up to and including this moment. */
  totals: ReplayCounters;
}

export interface Replay {
  start: string | null;
  end: string | null;
  /** Bucket width used to group events and edges, in milliseconds (0 = one moment per distinct second). */
  bucket_ms: number;
  /** Edges first seen before the incident started: drawn from the beginning, dimmed. */
  background_edges: string[];
  background_nodes: string[];
  moments: ReplayMoment[];
}

export interface ReplayOptions {
  /** Most moments to return; wider buckets are used above this. */
  maxMoments?: number;
  /** Most events listed per moment (the counters still count all of them). */
  maxEventsPerMoment?: number;
}

const ms = (iso: string) => {
  const t = Date.parse(iso);
  return Number.isFinite(t) ? t : NaN;
};

const STEPS = [1_000, 5_000, 15_000, 60_000, 5 * 60_000, 15 * 60_000, 60 * 60_000, 6 * 60 * 60_000, 24 * 60 * 60_000];

export function buildReplay(
  edges: ReplayEdgeIn[],
  events: ReplayEventIn[],
  window: { start: string; end: string },
  opts: ReplayOptions = {},
): Replay {
  const maxMoments = opts.maxMoments ?? 150;
  const maxEvents = opts.maxEventsPerMoment ?? 8;
  const start = ms(window.start);
  const evs = events
    .filter((e) => Number.isFinite(ms(e.time)))
    .sort((a, b) => ms(a.time) - ms(b.time) || (a.id < b.id ? -1 : 1));
  const firstEvent = evs.length ? ms(evs[0]!.time) : NaN;
  const t0 = Number.isFinite(start) ? (Number.isFinite(firstEvent) ? Math.min(start, firstEvent) : start) : firstEvent;

  const background: ReplayEdgeIn[] = [];
  const timed: ReplayEdgeIn[] = [];
  for (const e of edges) {
    const t = ms(e.first_seen);
    if (!Number.isFinite(t) || !Number.isFinite(t0) || t < t0) background.push(e);
    else timed.push(e);
  }

  const times = [...timed.map((e) => ms(e.first_seen)), ...evs.map((e) => ms(e.time))];
  if (!times.length)
    return {
      start: window.start ?? null,
      end: window.end ?? null,
      bucket_ms: 0,
      background_edges: background.map((e) => e.id),
      background_nodes: nodesOf(background),
      moments: [],
    };

  const lo = Math.min(...times);
  const bucketOf = (w: number) => (t: number) => (w === 0 ? Math.floor(t / 1000) : Math.floor((t - lo) / w));
  let width = 0;
  const distinct = (w: number) => new Set(times.map(bucketOf(w))).size;
  if (distinct(0) > maxMoments) width = STEPS.find((w) => distinct(w) <= maxMoments) ?? STEPS[STEPS.length - 1]!;
  const key = bucketOf(width);

  const buckets = new Map<number, { edges: ReplayEdgeIn[]; events: ReplayEventIn[]; at: number }>();
  const slot = (t: number) => {
    const k = key(t);
    let b = buckets.get(k);
    if (!b) buckets.set(k, (b = { edges: [], events: [], at: t }));
    b.at = Math.min(b.at, t);
    return b;
  };
  for (const e of timed) slot(ms(e.first_seen)).edges.push(e);
  for (const e of evs) slot(ms(e.time)).events.push(e);

  const seenNodes = new Set(nodesOf(background));
  const hosts = new Set<string>();
  const techs = new Set<string>();
  let edgeCount = background.length;
  let eventCount = 0;
  const moments: ReplayMoment[] = [];
  for (const [, b] of [...buckets.entries()].sort((a, b) => a[0] - b[0])) {
    const newNodes: string[] = [];
    for (const e of b.edges.sort((x, y) => ms(x.first_seen) - ms(y.first_seen) || (x.id < y.id ? -1 : 1)))
      for (const n of [e.source, e.target])
        if (!seenNodes.has(n)) {
          seenNodes.add(n);
          newNodes.push(n);
        }
    for (const e of b.events) {
      if (e.host) hosts.add(e.host.toUpperCase());
      for (const t of e.techniques) techs.add(t);
    }
    edgeCount += b.edges.length;
    eventCount += b.events.length;
    moments.push({
      index: moments.length,
      at: new Date(b.at).toISOString(),
      new_edges: b.edges.map((e) => e.id),
      new_nodes: newNodes,
      events: b.events.slice(0, maxEvents).map((e) => ({
        id: e.id,
        time: e.time,
        summary: e.summary,
        host: e.host,
        techniques: e.techniques,
        ...(e.role ? { role: e.role } : {}),
      })),
      totals: {
        nodes: seenNodes.size,
        edges: edgeCount,
        events: eventCount,
        hosts: hosts.size,
        techniques: techs.size,
      },
    });
  }
  return {
    start: window.start ?? null,
    end: window.end ?? null,
    bucket_ms: width,
    background_edges: background.map((e) => e.id),
    background_nodes: nodesOf(background),
    moments,
  };
}

function nodesOf(edges: ReplayEdgeIn[]): string[] {
  const s = new Set<string>();
  for (const e of edges) {
    s.add(e.source);
    s.add(e.target);
  }
  return [...s];
}
