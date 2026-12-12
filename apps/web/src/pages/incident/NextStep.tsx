import { useState } from 'react';
import { useData } from '../../hooks';
import { Safe, label, plain } from '../../text';
import type { PredictionView } from '../../types';
import { Card, ClassBadge, Empty, ErrorLine, StatusBadge } from '../../components/ui';

const pct = (x: number) => `${Math.round(x * 100)}%`;

/** Attacker next-step prediction: where the attacker can go next, what they usually do next, and what was done first. */
export function NextStepTab({ id }: { id: string }) {
  const [potential, setPotential] = useState(true);
  const { data, error } = useData<PredictionView>(`/v1/incidents/${id}/prediction?potential=${potential}`, 30000);
  return (
    <>
      <div className="filters">
        <label className="small">
          <input type="checkbox" checked={potential} onChange={(e) => setPotential(e.target.checked)} /> Include
          possible moves not seen yet (admin rights, reachable vulnerable hosts)
        </label>
      </div>
      <ErrorLine error={error} />
      {data && (
        <div className="cols">
          <Card title="Where the attacker can go next">
            <p className="small muted">
              The attacker holds{' '}
              {data.foothold.map((f, i) => (
                <span key={f.id}>
                  {i > 0 && ', '}
                  <Safe text={f.name} />
                </span>
              ))}
              .
            </p>
            {!data.targets.length && (
              <Empty>
                No further move found within two steps of what the attacker holds.
                {data.foothold.some((f) => f.crown_jewel) &&
                  ` The attacker already reaches the crown jewel ${data.foothold
                    .filter((f) => f.crown_jewel)
                    .map((f) => plain(f.name))
                    .join(', ')}, so containing it comes first.`}
              </Empty>
            )}
            <ol className="predict-list">
              {data.targets.map((t) => (
                <li key={t.id} data-testid="predicted-target">
                  <div className="predict-head">
                    <b>
                      <Safe text={t.name} />
                    </b>{' '}
                    <span className="muted small">{t.label === 'Asset' ? 'host' : 'account'}</span>
                    {t.crown_jewel && <span className="badge sev-critical">crown jewel</span>}
                    <span className="likelihood" title="How likely this is the next move">
                      <span className="track">
                        <span className="bar" style={{ width: pct(t.likelihood) }} />
                      </span>
                      <span className="small">{pct(t.likelihood)}</span>
                    </span>
                  </div>
                  <div className="small">
                    {t.names.map((n, i) => (
                      <span key={i}>
                        {i > 0 && (
                          <>
                            {' '}
                            <span className="muted">—{t.hops[i - 1]!.via}→</span>{' '}
                          </>
                        )}
                        <Safe text={n} />
                      </span>
                    ))}
                  </div>
                  <div className="small">
                    {t.hops.map((h, i) => (
                      <ClassBadge key={i} value={h.evidence_class} />
                    ))}
                  </div>
                </li>
              ))}
            </ol>
          </Card>
          <Card title="What they usually do next">
            {data.next_tactics.length > 0 && (
              <p className="small muted">Kill-chain stages not seen yet: {data.next_tactics.map(label).join(', ')}.</p>
            )}
            {!data.techniques.length && <Empty>No prediction for these techniques.</Empty>}
            <ul className="predict-list">
              {data.techniques.map((t) => (
                <li key={t.technique_id} data-testid="predicted-technique">
                  <div className="predict-head">
                    <b>{t.technique_id}</b> {t.name}{' '}
                    <span className="likelihood">
                      <span className="track">
                        <span className="bar" style={{ width: pct(t.likelihood) }} />
                      </span>
                      <span className="small">{pct(t.likelihood)}</span>
                    </span>
                  </div>
                  <div className="small muted">
                    {label(t.tactic)}
                    {t.because.length > 0
                      ? ` · usually follows ${t.because.join(', ')}`
                      : ' · next stage of the attack'}
                  </div>
                </li>
              ))}
            </ul>
          </Card>
          <Card title="Done ahead of the attacker">
            {!data.actions.length && !data.preemptive.length && (
              <Empty>No pre-emptive action: no likely next move to cut.</Empty>
            )}
            {data.actions.map((a) => (
              <div key={a.id} className="action-line" data-testid="preemptive-action">
                <b>{label(a.action_type)}</b> <Safe text={a.target} /> <StatusBadge value={a.status} />
                <div className="small muted">
                  <Safe text={a.reason} />
                </div>
              </div>
            ))}
            {!data.actions.length &&
              data.preemptive.map((s, i) => (
                <div key={i} className="action-line">
                  <b>{label(s.action)}</b> <Safe text={s.target.label} />{' '}
                  <span className="muted small">suggested, not created yet</span>
                  <div className="small muted">
                    <Safe text={s.reason} />
                  </div>
                </div>
              ))}
            <p className="small muted">
              Pre-emptive actions go through the same approval policy as the playbooks. Approve or reject waiting ones
              on the Response tab.
            </p>
          </Card>
        </div>
      )}
    </>
  );
}
