import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useData } from '../hooks';
import { Safe, ago } from '../text';
import type { IncidentSummary } from '../types';
import { NoIncidents } from '../components/NoIncidents';
import { ErrorLine, RiskMeter, SeverityBadge, StatusBadge } from '../components/ui';

const STATUSES = ['new', 'triaged', 'investigating', 'contained', 'resolved', 'false_positive', 'closed'];
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

export function IncidentsPage() {
  const [status, setStatus] = useState('open');
  const [severity, setSeverity] = useState('');
  const [q, setQ] = useState('');
  const qs = new URLSearchParams({ limit: '100' });
  if (status === 'open') qs.set('open', 'true');
  else if (status) qs.set('status', status);
  if (severity) qs.set('severity', severity);
  if (q.trim()) qs.set('q', q.trim());
  const { data, error, loading } = useData<{ items: IncidentSummary[] }>(`/v1/incidents?${qs}`, 10000);

  return (
    <>
      <header className="page-head">
        <h1>Incidents</h1>
        <div className="filters">
          <select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">
            <option value="open">Open</option>
            <option value="">All statuses</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                {s.replace('_', ' ')}
              </option>
            ))}
          </select>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity">
            <option value="">All severities</option>
            {SEVERITIES.map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
          <input
            placeholder="Search title or technique (T1003)"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            aria-label="Search"
          />
          {loading && <span className="muted small">refreshing…</span>}
        </div>
      </header>
      <ErrorLine error={error} />
      {data && !data.items.length && (
        <NoIncidents
          filtered={status !== '' || !!severity || !!q.trim()}
          onShowAll={() => {
            setStatus('');
            setSeverity('');
            setQ('');
          }}
        />
      )}
      {data && data.items.length > 0 && (
        <table className="grid">
          <thead>
            <tr>
              <th>#</th>
              <th>Incident</th>
              <th>Severity</th>
              <th>Risk</th>
              <th>Status</th>
              <th>Techniques</th>
              <th>Events</th>
              <th>Last activity</th>
            </tr>
          </thead>
          <tbody>
            {data.items.map((i) => (
              <tr key={i.id}>
                <td className="muted">{i.number}</td>
                <td>
                  <Link to={`/incidents/${i.id}`}>
                    <Safe text={i.title} />
                  </Link>
                  {i.awaiting_approval > 0 && (
                    <span className="badge st-awaiting_approval" title="Actions waiting for approval">
                      {i.awaiting_approval} to approve
                    </span>
                  )}
                </td>
                <td>
                  <SeverityBadge value={i.severity} />
                </td>
                <td>
                  <RiskMeter score={i.risk_score} />
                </td>
                <td>
                  <StatusBadge value={i.status} />
                </td>
                <td className="mono small">
                  {i.techniques.slice(0, 4).join(' ')}
                  {i.techniques.length > 4 && ` +${i.techniques.length - 4}`}
                </td>
                <td>{i.events}</td>
                <td title={i.last_seen}>{ago(i.last_seen)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}
