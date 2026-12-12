import { useState } from 'react';
import { useData } from '../../hooks';
import { Safe, label } from '../../text';
import type { Analysis } from '../../types';
import { Card, ClassBadge, Empty, ErrorLine, RiskMeter } from '../../components/ui';

/**
 * Attack paths toward crown jewels and the blast radius from the compromised entities. "What if" adds POTENTIAL
 * edges (reachability, vulnerabilities, rights that were never used) so the analyst sees where the attacker could
 * go next, and how the risk score would change.
 */
export function AnalysisTab({ id }: { id: string }) {
  const [whatIf, setWhatIf] = useState(false);
  const { data, error, loading } = useData<Analysis>(`/v1/incidents/${id}/analysis?what_if=${whatIf}`);
  const base = useData<Analysis>(whatIf ? `/v1/incidents/${id}/analysis?what_if=false` : null);
  return (
    <>
      <div className="filters">
        <label className="small">
          <input type="checkbox" checked={whatIf} onChange={(e) => setWhatIf(e.target.checked)} /> What if: include
          potential moves the attacker has not made yet
        </label>
        {loading && <span className="muted small">computing…</span>}
      </div>
      <ErrorLine error={error} />
      {data && (
        <div className="cols">
          <div>
            <Card title={`Paths to crown jewels (${data.paths.length}${data.paths_truncated ? '+' : ''})`}>
              {!data.paths.length && (
                <Empty>
                  {whatIf
                    ? 'No path to a crown jewel, even counting potential moves.'
                    : 'No observed or inferred path reaches a crown jewel. Try "What if".'}
                </Empty>
              )}
              {data.paths.map((p, i) => (
                <div key={i} className="path">
                  <div className="row small">
                    <b>Path {i + 1}</b> <ClassBadge value={p.weakestClass} />
                    <span className="muted">
                      score {(p.score * 100).toFixed(0)}% · {p.hops.length} hops
                    </span>
                  </div>
                  <ol className="hops">
                    {p.hops.map((h, j) => (
                      <li key={j}>
                        <Safe text={p.names[j] ?? h.from} /> <span className={`via ${h.evidenceClass}`}>{h.via}</span>{' '}
                        <Safe text={p.names[j + 1] ?? h.to} />
                        {h.derivation && <span className="muted small"> ({h.derivation})</span>}
                      </li>
                    ))}
                  </ol>
                </div>
              ))}
            </Card>
          </div>
          <div>
            <Card title="Risk">
              <div className="row">
                <RiskMeter score={data.risk.score} />
                {whatIf && base.data && base.data.risk.score !== data.risk.score && (
                  <span className="small">
                    was {base.data.risk.score} without potential moves (
                    {data.risk.score - base.data.risk.score > 0 ? '+' : ''}
                    {data.risk.score - base.data.risk.score})
                  </span>
                )}
              </div>
              <table className="grid compact">
                <tbody>
                  {[...data.risk.factors]
                    .sort((a, b) => b.contribution - a.contribution)
                    .filter((f) => f.contribution > 0)
                    .map((f) => (
                      <tr key={f.name}>
                        <td>{label(f.name)}</td>
                        <td className="num">+{f.contribution.toFixed(1)}</td>
                        <td className="muted small">{f.reason}</td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </Card>
            <Card title="Blast radius">
              <div className="stats">
                <Stat n={data.blast.summary.assets} l="assets" />
                <Stat n={data.blast.summary.identities} l="identities" />
                <Stat n={data.blast.summary.crownJewels} l="crown jewels" warn />
                <Stat n={data.blast.summary.criticalAssets} l="critical assets" warn />
                <Stat n={data.blast.summary.privilegedIdentities} l="privileged accounts" warn />
              </div>
              <table className="grid compact">
                <tbody>
                  {[...data.blast.reached]
                    .sort((a, b) => Number(b.crownJewel) - Number(a.crownJewel) || a.hops - b.hops)
                    .slice(0, 40)
                    .map((r) => (
                      <tr key={r.id}>
                        <td className="muted small">{r.label}</td>
                        <td>
                          <Safe text={data.blast.names[r.id] ?? r.id} />
                          {r.crownJewel && <span className="badge sev-critical">crown jewel</span>}
                        </td>
                        <td className="small">
                          {r.hops} hop{r.hops === 1 ? '' : 's'}
                        </td>
                        <td>
                          <ClassBadge value={r.weakestClass} />
                        </td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </Card>
          </div>
        </div>
      )}
    </>
  );
}

const Stat = ({ n, l, warn }: { n: number; l: string; warn?: boolean }) => (
  <div className={`stat ${warn && n > 0 ? 'warn' : ''}`}>
    <b>{n}</b>
    <span>{l}</span>
  </div>
);
