import { useState } from 'react';
import { useData } from '../hooks';
import type { ResponseAction } from '../types';
import { ActionRow } from '../components/ActionRow';
import { Empty, ErrorLine } from '../components/ui';

const ALL = 'proposed,awaiting_approval,approved,executing,succeeded,failed,rejected,cancelled,rolled_back';

export function ActionsPage({ approvals }: { approvals?: boolean }) {
  const [status, setStatus] = useState('');
  const q = approvals ? 'awaiting_approval' : status || ALL;
  const { data, error, reload } = useData<{ items: ResponseAction[] }>(`/v1/actions?status=${q}&limit=500`, 10000);
  const items = data ? [...data.items].reverse() : [];
  return (
    <>
      <header className="page-head">
        <h1>{approvals ? 'Waiting for approval' : 'Response log'}</h1>
        {!approvals && (
          <div className="filters">
            <select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">
              <option value="">All</option>
              {ALL.split(',').map((s) => (
                <option key={s} value={s}>
                  {s.replace('_', ' ')}
                </option>
              ))}
            </select>
          </div>
        )}
      </header>
      {approvals && (
        <p className="muted small">
          Actions the policy would not run on its own: high-impact steps, crown jewels and domain controllers. Approving
          runs the action at once; it can be rolled back where the action allows.
        </p>
      )}
      <ErrorLine error={error} />
      {data && !items.length && <Empty>{approvals ? 'Nothing is waiting for you.' : 'No actions.'}</Empty>}
      {items.map((a) => (
        <ActionRow key={a.id} a={a} onChanged={reload} showIncident />
      ))}
    </>
  );
}
