import { useState } from 'react';
import { download, post } from '../api';
import { useData } from '../hooks';
import { atLeast, useSession } from '../session';
import { fmtTime, label } from '../text';
import type { ReportsView } from '../types';
import { Card, Empty, ErrorLine } from './ui';

/** Incident reports (PDF): written automatically when the incident is closed, or on request. */
export function ReportsCard({ incidentId, number }: { incidentId: string; number: number }) {
  const { user } = useSession();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const { data, error, reload } = useData<ReportsView>(`/v1/incidents/${incidentId}/reports`, 10000);
  const canWrite = atLeast(user.role, 'analyst');
  return (
    <Card
      title="Incident report (PDF)"
      actions={
        canWrite && (
          <button
            type="button"
            disabled={busy || data?.pending}
            onClick={async () => {
              setBusy(true);
              setErr(null);
              try {
                await post(`/v1/incidents/${incidentId}/reports`, {});
                reload();
              } catch (e) {
                setErr((e as Error).message);
              } finally {
                setBusy(false);
              }
            }}
          >
            {data?.pending ? 'Writing…' : 'Write report now'}
          </button>
        )
      }
    >
      <ErrorLine error={error ?? err} />
      {data && !data.items.length && (
        <Empty>
          {data.pending
            ? 'The report is being written.'
            : 'A report is written automatically when the incident is resolved, closed or marked a false positive.'}
        </Empty>
      )}
      <ul className="reports">
        {data?.items.map((r) => (
          <li key={r.id} data-testid="report">
            <button
              type="button"
              className="link"
              onClick={() =>
                download(`/v1/incidents/${incidentId}/reports/${r.id}/pdf`, `tracea-incident-${number}.pdf`).catch(
                  (e: Error) => setErr(e.message),
                )
              }
            >
              Download
            </button>{' '}
            <span className="small">
              {fmtTime(r.created_at)} · {r.trigger === 'manual' ? 'on request' : `on ${label(r.trigger)}`} · {r.pages}{' '}
              pages · {Math.round(r.size_bytes / 1024)} KB
            </span>
            <div className="muted small mono" title="SHA-256 of the file">
              {r.sha256.slice(0, 16)}…
            </div>
          </li>
        ))}
      </ul>
    </Card>
  );
}
