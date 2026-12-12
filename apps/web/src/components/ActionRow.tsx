import { useState } from 'react';
import { Link } from 'react-router-dom';
import { post } from '../api';
import { atLeast, useSession } from '../session';
import { Safe, ago, fmtTime, label } from '../text';
import type { ResponseAction } from '../types';
import { ErrorLine, SeverityBadge, StatusBadge } from './ui';

/** One response action with the buttons its state and the user's role allow. The API re-checks everything. */
export function ActionRow({
  a,
  onChanged,
  showIncident,
}: {
  a: ResponseAction;
  onChanged: () => void;
  showIncident?: boolean;
}) {
  const { user } = useSession();
  const [mode, setMode] = useState<'reject' | 'rollback' | null>(null);
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState(false);
  const run = async (path: string, body: unknown) => {
    setBusy(true);
    try {
      await post(`/v1/actions/${a.id}/${path}`, body);
      setMode(null);
      setText('');
      setError(null);
      onChanged();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const analyst = atLeast(user.role, 'analyst');
  return (
    <div className={`action st-border-${a.status}`}>
      <div className="row">
        <b>{label(a.action_type)}</b>
        <span>
          on <Safe text={a.target.label} />
        </span>
        <SeverityBadge value={a.risk_level} />
        <StatusBadge value={a.status} />
        <span className="muted small">
          {a.mode === 'auto' ? 'automatic' : label(a.mode)} · {a.proposed_by} · {ago(a.created_at)}
        </span>
        {showIncident && (
          <Link className="small" to={`/incidents/${a.incident_id}/response`}>
            incident
          </Link>
        )}
        <button className="link small" onClick={() => setOpen(!open)}>
          {open ? 'hide' : 'details'}
        </button>
      </div>
      <div className="small">
        <Safe text={a.reason} />
      </div>
      {a.status === 'awaiting_approval' && (
        <div className="small muted">
          Needs approval because {a.mode_reason}
          {a.expires_at && <> · expires {fmtTime(a.expires_at)}</>}
        </div>
      )}
      {analyst && (
        <div className="row">
          {a.status === 'awaiting_approval' && (
            <>
              <button className="primary" disabled={busy} onClick={() => void run('decision', { decision: 'approve' })}>
                Approve and run
              </button>
              <button disabled={busy} onClick={() => setMode('reject')}>
                Reject
              </button>
            </>
          )}
          {a.can_roll_back && (
            <button disabled={busy} onClick={() => setMode('rollback')}>
              Roll back
            </button>
          )}
          {a.status === 'failed' && (
            <button disabled={busy} onClick={() => void run('retry', {})}>
              Retry
            </button>
          )}
        </div>
      )}
      {mode && (
        <div className="reason">
          <input
            autoFocus
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder={mode === 'reject' ? 'Why reject? (required)' : 'Why roll back? (required)'}
          />
          <button
            className="primary"
            disabled={busy || text.trim().length < 3}
            onClick={() =>
              void (mode === 'reject'
                ? run('decision', { decision: 'reject', comment: text })
                : run('rollback', { reason: text }))
            }
          >
            Confirm
          </button>
          <button className="link" onClick={() => setMode(null)}>
            Cancel
          </button>
        </div>
      )}
      <ErrorLine error={error} />
      {open && (
        <div className="details small">
          <div>Policy: {a.mode_reason}</div>
          {a.approvals.map((p, i) => (
            <div key={i}>
              {p.decision === 'approve' ? 'Approved' : 'Rejected'} by {p.by} ({p.role ?? 'analyst'}) {fmtTime(p.at)}
              {p.comment && <> — {p.comment}</>}
            </div>
          ))}
          <ol className="history">
            {a.history.map((h, i) => (
              <li key={i}>
                <span className="muted">{fmtTime(h.at)}</span> {h.from ? `${label(h.from)} → ` : ''}
                <b>{label(h.to)}</b> by {h.by}
                {h.note && (
                  <>
                    {' '}
                    — <Safe text={h.note} />
                  </>
                )}
              </li>
            ))}
          </ol>
          {a.result && <pre>{JSON.stringify(a.result, null, 2)}</pre>}
        </div>
      )}
    </div>
  );
}
