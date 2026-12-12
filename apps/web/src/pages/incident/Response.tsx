import { useState } from 'react';
import { post } from '../../api';
import { atLeast, useSession } from '../../session';
import { Safe, label } from '../../text';
import type { IncidentDetail, ResponseAction } from '../../types';
import { ActionRow } from '../../components/ActionRow';
import { Card, Empty, ErrorLine } from '../../components/ui';

// Mirrors the action catalogue in packages/domain/src/response/catalog.ts (target kind per action).
const ACTIONS: { type: string; target: string; help: string }[] = [
  { type: 'collect_triage', target: 'asset', help: 'Collect a triage package from the host' },
  { type: 'isolate_host', target: 'asset', help: 'Cut the host off the network except the EDR channel' },
  { type: 'kill_process', target: 'process', help: 'Terminate the process and its children' },
  { type: 'quarantine_file', target: 'file', help: 'Move the file to quarantine' },
  { type: 'disable_account', target: 'identity', help: 'Disable the account' },
  { type: 'reset_password', target: 'identity', help: 'Force a password reset' },
  { type: 'revoke_sessions', target: 'identity', help: 'Revoke sessions and tickets' },
  { type: 'remove_group_member', target: 'membership', help: 'Remove the account from the group' },
  { type: 'block_ip', target: 'ip', help: 'Block the IP at the firewall' },
];
const ENTITY_FOR: Record<string, string[]> = {
  asset: ['asset'],
  identity: ['identity'],
  process: ['process'],
  file: ['file'],
  ip: ['ip'],
  membership: ['membership', 'group'],
};

export function ResponseTab({
  inc,
  actions,
  reload,
}: {
  inc: IncidentDetail;
  actions: ResponseAction[] | null;
  reload: () => void;
}) {
  const { user } = useSession();
  if (!actions) return null;
  const order = [
    'awaiting_approval',
    'executing',
    'approved',
    'proposed',
    'failed',
    'succeeded',
    'rolled_back',
    'rejected',
    'cancelled',
  ];
  const sorted = [...actions].sort((a, b) => order.indexOf(a.status) - order.indexOf(b.status));
  return (
    <div className="cols wide-left">
      <Card title="Response actions">
        {!sorted.length && <Empty>No actions yet. Playbooks run when the incident's risk is high enough.</Empty>}
        {sorted.map((a) => (
          <ActionRow key={a.id} a={a} onChanged={reload} />
        ))}
      </Card>
      {atLeast(user.role, 'analyst') && <ManualAction inc={inc} onDone={reload} />}
    </div>
  );
}

function ManualAction({ inc, onDone }: { inc: IncidentDetail; onDone: () => void }) {
  const [type, setType] = useState('collect_triage');
  const [target, setTarget] = useState('');
  const [reason, setReason] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const spec = ACTIONS.find((a) => a.type === type)!;
  const candidates = [
    ...new Map(
      inc.entities.filter((e) => ENTITY_FOR[spec.target]?.includes(e.type)).map((e) => [`${e.type}:${e.id}`, e]),
    ).values(),
  ];
  const submit = async () => {
    const e = candidates.find((c) => `${c.type}:${c.id}` === target);
    if (!e) return;
    try {
      const r = await post<ResponseAction>(`/v1/incidents/${inc.id}/actions`, {
        action_type: type,
        reason,
        target: { type: spec.target, id: e.id, label: e.name },
      });
      setMsg(
        r.status === 'awaiting_approval'
          ? `Waiting for approval: ${r.mode_reason}`
          : `${label(r.action_type)} is ${label(r.status)}.`,
      );
      setError(null);
      setReason('');
      onDone();
    } catch (err) {
      setError((err as Error).message);
    }
  };
  return (
    <Card title="Run an action">
      <p className="muted small">The same approval policy applies as for automatic actions.</p>
      <label>
        Action
        <select
          value={type}
          onChange={(e) => {
            setType(e.target.value);
            setTarget('');
          }}
        >
          {ACTIONS.map((a) => (
            <option key={a.type} value={a.type}>
              {label(a.type)}
            </option>
          ))}
        </select>
      </label>
      <p className="small muted">{spec.help}</p>
      <label>
        Target
        <select value={target} onChange={(e) => setTarget(e.target.value)}>
          <option value="">Choose…</option>
          {candidates.map((c) => (
            <option key={`${c.type}:${c.id}`} value={`${c.type}:${c.id}`}>
              {c.name.replace(/[‎‏‪-‮⁦-⁩]/g, '[!]')}
            </option>
          ))}
        </select>
      </label>
      {!candidates.length && <p className="small muted">This incident has no {spec.target} entity to act on.</p>}
      <label>
        Reason
        <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Why (kept in the audit log)" />
      </label>
      <button className="primary" disabled={!target || reason.trim().length < 3} onClick={() => void submit()}>
        Request
      </button>
      {msg && (
        <p className="ok">
          <Safe text={msg} />
        </p>
      )}
      <ErrorLine error={error} />
    </Card>
  );
}
