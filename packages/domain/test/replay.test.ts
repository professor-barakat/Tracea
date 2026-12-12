import { describe, expect, it } from 'vitest';
import { buildReplay } from '../src/graph/replay.js';

const e = (id: string, s: string, t: string, at: string) => ({ id, source: s, target: t, first_seen: at });
const ev = (id: string, at: string, host = 'WS1', techniques: string[] = []) => ({
  id,
  time: at,
  summary: `event ${id}`,
  host,
  techniques,
});

describe('buildReplay (attack time machine)', () => {
  const window = { start: '2026-12-12T07:00:00.000Z', end: '2026-12-12T07:10:00.000Z' };

  it('orders moments in time and adds nodes the first time an edge brings them in', () => {
    const r = buildReplay(
      [
        e('ref', 'A', 'Z', '2020-01-01T00:00:00.000Z'),
        e('e2', 'B', 'C', '2026-12-12T07:05:00.000Z'),
        e('e1', 'A', 'B', '2026-12-12T07:01:00.000Z'),
      ],
      [
        ev('x1', '2026-12-12T07:01:00.200Z', 'WS1', ['T1059']),
        ev('x2', '2026-12-12T07:05:00.000Z', 'ws2', ['T1059', 'T1003']),
      ],
      window,
    );
    expect(r.background_edges).toEqual(['ref']);
    expect(r.background_nodes.sort()).toEqual(['A', 'Z']);
    expect(r.moments.map((m) => m.new_edges)).toEqual([['e1'], ['e2']]);
    expect(r.moments[0]!.new_nodes).toEqual(['B']);
    expect(r.moments[1]!.new_nodes).toEqual(['C']);
    expect(r.moments[1]!.totals).toEqual({ nodes: 4, edges: 3, events: 2, hosts: 2, techniques: 2 });
    expect(r.moments[0]!.at).toBe('2026-12-12T07:01:00.000Z');
  });

  it('widens the buckets to stay under the moment limit', () => {
    const evs = Array.from({ length: 400 }, (_, i) =>
      ev(`x${i}`, new Date(Date.parse(window.start) + i * 1000).toISOString()),
    );
    const r = buildReplay([], evs, window, { maxMoments: 50, maxEventsPerMoment: 3 });
    expect(r.moments.length).toBeLessThanOrEqual(50);
    expect(r.bucket_ms).toBeGreaterThan(0);
    expect(r.moments.at(-1)!.totals.events).toBe(400);
    expect(r.moments.every((m) => m.events.length <= 3)).toBe(true);
  });

  it('returns no moments for an empty incident', () => {
    const r = buildReplay([], [], window);
    expect(r.moments).toEqual([]);
  });
});
