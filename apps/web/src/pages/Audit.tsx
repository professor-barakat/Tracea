import { useState } from 'react';
import { api } from '../api';
import { useData } from '../hooks';
import { Safe, fmtTime } from '../text';
import type { AuditEntry } from '../types';
import { ErrorLine } from '../components/ui';

export function AuditPage() {
  const [before, setBefore] = useState<string[]>([]);
  const cur = before[before.length - 1];
  const { data, error } = useData<{ items: AuditEntry[]; next_before: string | null }>(
    `/v1/audit?limit=100${cur ? `&before=${cur}` : ''}`,
  );
  const [verify, setVerify] = useState<{ entries: number; intact: boolean; first_broken_id: string | null } | null>(
    null,
  );
  return (
    <>
      <header className="page-head">
        <h1>Audit log</h1>
        <div className="filters">
          <button onClick={() => void api<typeof verify>('/v1/audit/verify').then(setVerify)}>Verify hash chain</button>
          {verify && (
            <span className={verify.intact ? 'ok' : 'error'}>
              {verify.intact
                ? `Intact: ${verify.entries} entries, none changed or removed.`
                : `Broken at entry ${verify.first_broken_id}: a row was changed outside the API.`}
            </span>
          )}
        </div>
      </header>
      <ErrorLine error={error} />
      <table className="grid compact">
        <thead>
          <tr>
            <th>#</th>
            <th>Time</th>
            <th>Actor</th>
            <th>Action</th>
            <th>Target</th>
            <th>Details</th>
          </tr>
        </thead>
        <tbody>
          {data?.items.map((e) => (
            <tr key={e.id}>
              <td className="muted small">{e.id}</td>
              <td className="small nowrap">{fmtTime(e.at)}</td>
              <td className="small">
                {e.actor_type}
                {e.actor_id && <span className="muted mono"> {e.actor_id.slice(0, 8)}</span>}
              </td>
              <td className="mono small">{e.action}</td>
              <td className="small">
                {e.target_type} <span className="muted mono">{e.target_id?.slice(0, 8)}</span>
              </td>
              <td className="small">
                <Safe text={JSON.stringify(e.details)} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="row">
        {before.length > 0 && <button onClick={() => setBefore(before.slice(0, -1))}>Newer</button>}
        {data?.next_before && <button onClick={() => setBefore([...before, data.next_before!])}>Older</button>}
      </div>
    </>
  );
}
