import { useState } from 'react';
import { ApiError, post } from '../../api';
import { useData } from '../../hooks';
import { atLeast, useSession } from '../../session';
import { Safe, ago, label } from '../../text';
import type { AiView } from '../../types';
import { Card, Empty, ErrorLine, StatusBadge } from '../../components/ui';

const short = (ids: string[]) => ids.map((i) => i.slice(0, 8)).join(', ');

/**
 * What the AI made of the incident: a summary, the story step by step, and the actions it recommended. Every line
 * shows what it cites; anything the grounding check removed is listed, so the analyst sees what was not trusted.
 */
export function AiTab({ id }: { id: string }) {
  const { user } = useSession();
  const { data, error, reload } = useData<AiView>(`/v1/incidents/${id}/ai`, 15000);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const rerun = async () => {
    setBusy(true);
    setMsg(null);
    try {
      await post(`/v1/incidents/${id}/ai/analyze`, {});
      setMsg('Analysis requested. It appears here when the worker has run it.');
      void reload();
    } catch (e) {
      setMsg(e instanceof ApiError ? e.message : (e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  if (!data) return <ErrorLine error={error} />;
  const a = data.analysis;
  const canRun = data.configured && atLeast(user.role, 'analyst');
  const status = new Map((data.actions ?? []).map((x) => [`${x.action_type}|${x.target_id}`, x.status]));
  return (
    <>
      <div className="filters">
        {a ? (
          <span className="small muted">
            {a.provider === 'rules' ? 'Rule-based analyst' : `${a.provider} · ${a.model}`} · {a.prompt_version} ·{' '}
            {ago(a.created_at)} · {a.latency_ms} ms ·{' '}
            <span className={a.grounded ? 'ok' : 'warn'}>{a.grounded ? 'fully grounded' : 'some items removed'}</span>
          </span>
        ) : (
          <span className="small muted">
            {data.configured ? 'No analysis yet.' : 'The AI service is not configured (AI_SERVICE_URL).'}
          </span>
        )}
        {canRun && (
          <button disabled={busy} onClick={() => void rerun()}>
            {a ? 'Run again' : 'Analyse now'}
          </button>
        )}
        {msg && <span className="small">{msg}</span>}
      </div>
      <ErrorLine error={error} />
      {!a && <Empty>The AI analyses an incident after its response plan runs.</Empty>}
      {a && (
        <div className="cols">
          <div>
            <Card title="Summary">
              {a.summary ? (
                <p title={`cites ${a.summary.citations.join(', ')}`}>
                  <Safe text={a.summary.text} />
                </p>
              ) : (
                <Empty>No summary.</Empty>
              )}
            </Card>
            <Card title={`What happened (${a.narrative.length} steps)`}>
              {!a.narrative.length && <Empty>No step could be tied to an event.</Empty>}
              <ol className="narrative">
                {a.narrative.map((n, i) => (
                  <li key={i}>
                    <Safe text={n.text} /> <span className="muted small mono">[{short(n.citations)}]</span>
                  </li>
                ))}
              </ol>
            </Card>
          </div>
          <div>
            <Card title={`Recommended actions (${a.recommendations.length})`}>
              {!a.recommendations.length && <Empty>Nothing to add to the response already planned.</Empty>}
              <table className="grid compact">
                <tbody>
                  {a.recommendations.map((r, i) => {
                    const st = status.get(`${r.action_type}|${r.target_id}`);
                    return (
                      <tr key={i}>
                        <td>
                          <span className={`urgency ${r.urgency}`}>{r.urgency}</span>
                        </td>
                        <td>
                          <b>{label(r.action_type)}</b> <Safe text={r.target_label} />
                          <div className="muted small">
                            <Safe text={r.reason} />
                          </div>
                        </td>
                        <td>
                          {st ? <StatusBadge value={st} /> : <span className="muted small">covered by playbook</span>}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              <p className="muted small">
                Each recommendation goes through the same approval policy as the playbooks. Risky ones wait in the
                Response tab.
              </p>
            </Card>
            {(a.grounding.dropped.length > 0 || a.grounding.notes.length > 0) && (
              <Card title="Grounding check">
                <ul className="small">
                  {a.grounding.dropped.map((d, i) => (
                    <li key={`d${i}`}>
                      Removed <Safe text={d.item} />: <Safe text={d.why} />
                    </li>
                  ))}
                  {a.grounding.notes.map((n, i) => (
                    <li key={`n${i}`} className="muted">
                      <Safe text={n} />
                    </li>
                  ))}
                </ul>
              </Card>
            )}
          </div>
        </div>
      )}
    </>
  );
}
