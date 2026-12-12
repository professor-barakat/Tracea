import { Suspense, lazy, useState } from 'react';
import { NavLink, Route, Routes, useParams } from 'react-router-dom';
import { ApiError, patch, post } from '../api';
import { useData } from '../hooks';
import { atLeast, useSession } from '../session';
import { Safe, fmtTime, label } from '../text';
import type { IncidentDetail, IncidentStatus, ResponseAction } from '../types';
import { Card, ClassBadge, Empty, ErrorLine, RiskMeter, SeverityBadge, StatusBadge } from '../components/ui';
import { TimelineTab } from './incident/Timeline';
import { AnalysisTab } from './incident/Analysis';
import { ResponseTab } from './incident/Response';
import { AiTab } from './incident/Ai';
import { NextStepTab } from './incident/NextStep';
import { ReportsCard } from '../components/Reports';

// Mirrors packages/domain/src/incident/state-machine.ts; the API enforces it, this only hides impossible buttons.
const NEXT: Record<IncidentStatus, IncidentStatus[]> = {
  new: ['triaged', 'investigating', 'false_positive'],
  triaged: ['investigating', 'false_positive'],
  investigating: ['contained', 'resolved', 'false_positive'],
  contained: ['investigating', 'resolved'],
  resolved: ['closed', 'investigating'],
  false_positive: ['closed', 'investigating'],
  closed: ['investigating'],
};
// Cytoscape is the largest dependency; load it only when the graph tab opens.
const GraphTab = lazy(() => import('./incident/Graph').then((m) => ({ default: m.GraphTab })));
const TimeMachineTab = lazy(() => import('./incident/TimeMachine').then((m) => ({ default: m.TimeMachineTab })));
const NEEDS_REASON: IncidentStatus[] = ['false_positive', 'resolved', 'closed'];

export function IncidentPage() {
  const { id } = useParams<{ id: string }>();
  const { data: inc, error, reload } = useData<IncidentDetail>(`/v1/incidents/${id}`, 15000);
  const actions = useData<{ items: ResponseAction[] }>(`/v1/actions?incident_id=${id}`, 10000);
  if (!inc) return <ErrorLine error={error} />;
  const pending = actions.data?.items.filter((a) => a.status === 'awaiting_approval').length ?? 0;
  return (
    <>
      <header className="page-head incident-head">
        <div>
          <div className="muted small">
            Incident #{inc.number} · first seen {fmtTime(inc.first_seen)} · last {fmtTime(inc.last_seen)}
          </div>
          <h1>
            <Safe text={inc.title} />
          </h1>
          <div className="row">
            <SeverityBadge value={inc.severity} />
            <StatusBadge value={inc.status} />
            <RiskMeter score={inc.risk_score} />
            <span className="muted small">confidence {Math.round(inc.confidence * 100)}%</span>
            <span className="mono small">{inc.techniques.join(' ')}</span>
          </div>
        </div>
        <StatusControls inc={inc} onChanged={reload} />
      </header>
      <ErrorLine error={error} />
      <nav className="tabs">
        <NavLink end to="">
          Overview
        </NavLink>
        <NavLink to="timeline">Timeline</NavLink>
        <NavLink to="graph">Attack graph</NavLink>
        <NavLink to="replay">Time machine</NavLink>
        <NavLink to="analysis">Paths & blast radius</NavLink>
        <NavLink to="next">Next step</NavLink>
        <NavLink to="ai">AI analysis</NavLink>
        <NavLink to="response">Response {pending > 0 && <span className="count">{pending}</span>}</NavLink>
      </nav>
      <Routes>
        <Route index element={<Overview inc={inc} onChanged={reload} />} />
        <Route path="timeline" element={<TimelineTab id={inc.id} />} />
        <Route
          path="graph"
          element={
            <Suspense fallback={<p className="muted">Loading graph…</p>}>
              <GraphTab id={inc.id} />
            </Suspense>
          }
        />
        <Route
          path="replay"
          element={
            <Suspense fallback={<p className="muted">Loading time machine…</p>}>
              <TimeMachineTab id={inc.id} />
            </Suspense>
          }
        />
        <Route path="analysis" element={<AnalysisTab id={inc.id} />} />
        <Route path="next" element={<NextStepTab id={inc.id} />} />
        <Route path="ai" element={<AiTab id={inc.id} />} />
        <Route
          path="response"
          element={<ResponseTab inc={inc} actions={actions.data?.items ?? null} reload={actions.reload} />}
        />
      </Routes>
    </>
  );
}

function StatusControls({ inc, onChanged }: { inc: IncidentDetail; onChanged: () => void }) {
  const { user } = useSession();
  const [to, setTo] = useState<IncidentStatus | null>(null);
  const [reason, setReason] = useState('');
  const [error, setError] = useState<string | null>(null);
  const users = useData<{ items: { id: string; name: string; role: string }[] }>(
    atLeast(user.role, 'analyst') ? '/v1/users' : null,
  );
  if (!atLeast(user.role, 'analyst')) return null;
  const options = inc.status === 'closed' && user.role !== 'admin' ? [] : NEXT[inc.status];
  const go = async (target: IncidentStatus) => {
    if (NEEDS_REASON.includes(target) && !reason.trim()) {
      setTo(target);
      return;
    }
    try {
      await post(`/v1/incidents/${inc.id}/transitions`, {
        to: target,
        reason: reason || undefined,
        version: inc.version,
      });
      setTo(null);
      setReason('');
      setError(null);
      onChanged();
    } catch (e) {
      setError(
        e instanceof ApiError && e.status === 409
          ? 'Someone else changed this incident. Reloaded.'
          : (e as Error).message,
      );
      onChanged();
    }
  };
  const assign = async (assignee: string) => {
    try {
      await patch(`/v1/incidents/${inc.id}`, { assignee: assignee || null, version: inc.version });
      onChanged();
    } catch (e) {
      setError((e as Error).message);
      onChanged();
    }
  };
  return (
    <div className="controls">
      <label className="small">
        Assignee{' '}
        <select value={inc.assignee?.id ?? ''} onChange={(e) => void assign(e.target.value)}>
          <option value="">Unassigned</option>
          {users.data?.items.map((u) => (
            <option key={u.id} value={u.id}>
              {u.name}
            </option>
          ))}
        </select>
      </label>
      <div className="row">
        {options.map((s) => (
          <button key={s} onClick={() => void go(s)} className={s === 'contained' ? 'primary' : ''}>
            {s === 'investigating' && inc.status !== 'new' && inc.status !== 'triaged' ? 'Reopen' : label(s)}
          </button>
        ))}
      </div>
      {to && (
        <div className="reason">
          <input
            autoFocus
            placeholder={`Why mark as ${label(to)}?`}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
          <button className="primary" disabled={!reason.trim()} onClick={() => void go(to)}>
            Confirm
          </button>
          <button className="link" onClick={() => setTo(null)}>
            Cancel
          </button>
        </div>
      )}
      <ErrorLine error={error} />
    </div>
  );
}

function Overview({ inc, onChanged }: { inc: IncidentDetail; onChanged: () => void }) {
  return (
    <div className="cols">
      <div>
        <Card title="What happened">
          {inc.matches.length === 0 && <Empty>No rule matches yet.</Empty>}
          {inc.matches.map((m) => (
            <div key={m.id} className="match">
              <div className="row">
                <b className="mono">{m.rule_id}</b>
                <span className="muted small">
                  v{m.rule_version} · confidence {Math.round(m.confidence * 100)}% · {m.events} events
                </span>
              </div>
              <ol className="steps">
                {m.explanation.map((s, i) => (
                  <li key={i}>
                    <span className="muted small">{fmtTime(s.at)}</span> <b>{s.step}</b> — <Safe text={s.summary} />
                  </li>
                ))}
              </ol>
            </div>
          ))}
        </Card>
        <Notes inc={inc} onChanged={onChanged} />
        <ReportsCard incidentId={inc.id} number={inc.number} />
      </div>
      <div>
        <Card title={`Why risk ${inc.risk?.score ?? '—'}`}>
          {!inc.risk && <Empty>Not scored yet.</Empty>}
          {inc.risk && (
            <>
              <p className="muted small">
                Model {inc.risk.model}, computed {fmtTime(inc.risk.computed_at)}. Each factor's contribution is its
                weight × its value.
              </p>
              <table className="grid compact">
                <tbody>
                  {[...inc.risk.factors]
                    .sort((a, b) => b.contribution - a.contribution)
                    .map((f) => (
                      <tr key={f.name}>
                        <td>{label(f.name)}</td>
                        <td className="num">+{f.contribution.toFixed(1)}</td>
                        <td className="muted small">{f.reason}</td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </>
          )}
        </Card>
        <Card title="Entities">
          <table className="grid compact">
            <tbody>
              {inc.entities.map((e) => (
                <tr key={`${e.type}:${e.id}:${e.role}`}>
                  <td className="muted small">{e.type}</td>
                  <td>
                    <Safe text={e.name} />
                    {!e.resolved && (
                      <span className="badge ev-UNKNOWN" title="Not matched to the asset or identity inventory">
                        unresolved
                      </span>
                    )}
                  </td>
                  <td className="muted small">{label(e.role)}</td>
                  <td className="small">
                    {e.facts && 'criticality' in e.facts && <>criticality {String(e.facts.criticality)}</>}
                    {e.facts && e.facts.privileged === true && <span className="badge sev-high">privileged</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
        <Card title="Evidence and history">
          <ul className="plain">
            {inc.evidence.map((e, i) => (
              <li key={i}>
                <ClassBadge value={e.evidence_class} /> <Safe text={e.summary} />{' '}
                <span className="muted small">{fmtTime(e.at)}</span>
              </li>
            ))}
            {inc.transitions.map((t, i) => (
              <li key={`t${i}`}>
                <StatusBadge value={t.to} /> by {t.by}
                {t.reason && <> — {t.reason}</>} <span className="muted small">{fmtTime(t.at)}</span>
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </div>
  );
}

function Notes({ inc, onChanged }: { inc: IncidentDetail; onChanged: () => void }) {
  const { user } = useSession();
  const [body, setBody] = useState('');
  const [error, setError] = useState<string | null>(null);
  const add = async () => {
    try {
      await post(`/v1/incidents/${inc.id}/notes`, { body });
      setBody('');
      onChanged();
    } catch (e) {
      setError((e as Error).message);
    }
  };
  return (
    <Card title="Analyst notes">
      {inc.notes.length === 0 && <Empty>No notes yet.</Empty>}
      {inc.notes.map((n) => (
        <div key={n.id} className="note">
          <div className="muted small">
            {n.author} · {fmtTime(n.at)}
          </div>
          <div className="pre">{n.body}</div>
        </div>
      ))}
      {atLeast(user.role, 'analyst') && (
        <div className="row">
          <textarea value={body} onChange={(e) => setBody(e.target.value)} placeholder="Add a note" rows={2} />
          <button disabled={!body.trim()} onClick={() => void add()}>
            Add
          </button>
        </div>
      )}
      <ErrorLine error={error} />
    </Card>
  );
}
