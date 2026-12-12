import { Fragment, useState } from 'react';
import { api } from '../../api';
import { useData } from '../../hooks';
import { Safe, fmtTime, label, plain } from '../../text';
import type { TimelineItem } from '../../types';
import { Empty, ErrorLine, SeverityBadge } from '../../components/ui';

export function TimelineTab({ id }: { id: string }) {
  const { data, error } = useData<{ total: number; items: TimelineItem[] }>(`/v1/incidents/${id}/timeline?limit=2000`);
  const [open, setOpen] = useState<string | null>(null);
  const [doc, setDoc] = useState<unknown>(null);
  const [host, setHost] = useState('');
  const show = async (eventId: string) => {
    if (open === eventId) return setOpen(null);
    setOpen(eventId);
    setDoc(null);
    setDoc(await api(`/v1/incidents/${id}/events/${eventId}`).catch((e: Error) => ({ error: e.message })));
  };
  if (!data) return <ErrorLine error={error} />;
  const hosts = [...new Set(data.items.map((i) => i.host).filter(Boolean))] as string[];
  const rows = host ? data.items.filter((i) => i.host === host) : data.items;
  return (
    <>
      <div className="filters">
        <span className="muted small">
          {data.items.length} of {data.total} events, oldest first
        </span>
        <select value={host} onChange={(e) => setHost(e.target.value)} aria-label="Host">
          <option value="">All hosts</option>
          {hosts.map((h) => (
            <option key={h}>{h}</option>
          ))}
        </select>
      </div>
      {!rows.length && <Empty>No events.</Empty>}
      <table className="grid timeline">
        <thead>
          <tr>
            <th>Time</th>
            <th>Host</th>
            <th>Event</th>
            <th>Severity</th>
            <th>Techniques</th>
            <th>Rule</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((e) => (
            <Fragment key={e.event_id}>
              <tr className={`clickable ${e.role === 'trigger' ? 'key' : ''}`} onClick={() => void show(e.event_id)}>
                <td className="small nowrap">{fmtTime(e.time)}</td>
                <td>{e.host}</td>
                <td>
                  <span className="muted small">{label(e.action)}</span> <Safe text={e.summary} />
                </td>
                <td>
                  <SeverityBadge value={e.severity.label} />
                </td>
                <td className="small">
                  {e.techniques.map((t) => (
                    <span key={t.id} className="mono" title={`${t.name ?? ''} (${Math.round(t.confidence * 100)}%)`}>
                      {t.id}{' '}
                    </span>
                  ))}
                </td>
                <td className="mono small">{e.rule_id ?? ''}</td>
              </tr>
              {open === e.event_id && (
                <tr className="doc">
                  <td colSpan={6}>
                    {doc === null ? (
                      <span className="muted">Loading…</span>
                    ) : (
                      <pre>{plain(JSON.stringify(doc, null, 2))}</pre>
                    )}
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
    </>
  );
}
