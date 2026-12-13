import { Link } from 'react-router-dom';
import { useData } from '../hooks';
import { atLeast, useSession } from '../session';
import { ago } from '../text';
import { Empty } from './ui';

interface Overview {
  events: { total: number; waiting: number; normalized: number; failed: number; last_received_at: string | null };
  pipeline_pending: number;
  incidents: { total: number; open: number };
}

const STUCK_MS = 5 * 60_000;

/**
 * What an empty incident list means, so a first start never looks broken: no data has arrived yet, the worker is
 * still building incidents (or is not running), nothing matched a rule, or the filters hide what exists.
 */
export function NoIncidents({ filtered, onShowAll }: { filtered: boolean; onShowAll: () => void }) {
  const { user } = useSession();
  const { data: o } = useData<Overview>('/v1/overview', 5000);
  if (!o) return <Empty>No incidents match.</Empty>;

  if (o.incidents.total > 0)
    return (
      <Empty>
        No incidents match these filters. There {o.incidents.total === 1 ? 'is' : 'are'} {o.incidents.total} incident
        {o.incidents.total === 1 ? '' : 's'} in all ({o.incidents.open} open).{' '}
        {filtered && (
          <button className="link" onClick={onShowAll}>
            Show all incidents
          </button>
        )}
      </Empty>
    );

  if (o.events.total === 0)
    return (
      <div className="empty-guide">
        <h2>No events have reached TRACEA yet</h2>
        <p>Incidents appear here once a source sends events. To see the demo attack (APT29, day 1):</p>
        <ul>
          <li>
            With Docker, the demo loads by itself when the stack starts: <code>docker compose --profile app up -d</code>
          </li>
          <li>
            Without Docker, run <code>pnpm demo</code> from the repository folder while the API is running.
          </li>
          {atLeast(user.role, 'admin') && (
            <li>
              To send your own logs, create an ingestion key in <Link to="/settings">Settings</Link>.
            </li>
          )}
        </ul>
      </div>
    );

  const busy = o.events.waiting > 0 || o.pipeline_pending > 0;
  const last = o.events.last_received_at ? Date.parse(o.events.last_received_at) : 0;
  if (busy && Date.now() - last > STUCK_MS)
    return (
      <div className="empty-guide">
        <h2>Events are waiting, but nothing is processing them</h2>
        <p>
          {o.events.waiting.toLocaleString()} of {o.events.total.toLocaleString()} events have waited since{' '}
          {ago(o.events.last_received_at!)}. The worker that builds incidents does not seem to be running. Start it with{' '}
          <code>docker compose --profile app up -d worker</code>, or <code>pnpm --filter @tracea/worker dev</code>{' '}
          without Docker.
        </p>
      </div>
    );
  if (busy)
    return (
      <Empty>
        Building incidents from {o.events.total.toLocaleString()} events ({o.events.normalized.toLocaleString()}{' '}
        processed so far). They appear here within a minute or two.
      </Empty>
    );

  return (
    <Empty>
      {o.events.total.toLocaleString()} events arrived and none of them matched a detection rule, so there is no
      incident yet.
      {o.events.failed > 0 && ` ${o.events.failed.toLocaleString()} events could not be read.`}
    </Empty>
  );
}
