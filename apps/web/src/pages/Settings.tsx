import { useEffect, useState } from 'react';
import { api, post, put } from '../api';
import { useData } from '../hooks';
import { atLeast, useSession } from '../session';
import { fmtTime } from '../text';
import type { ResponsePolicy, Severity } from '../types';
import { Card, ErrorLine } from '../components/ui';

const LEVELS: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];

export function SettingsPage() {
  const { user } = useSession();
  return (
    <>
      <header className="page-head">
        <h1>Settings</h1>
      </header>
      <div className="cols">
        <PolicyCard admin={user.role === 'admin'} />
        <div>
          {atLeast(user.role, 'analyst') && <UsersCard />}
          {user.role === 'admin' && <SourcesCard />}
        </div>
      </div>
    </>
  );
}

function PolicyCard({ admin }: { admin: boolean }) {
  const { data, error, reload } = useData<ResponsePolicy>('/v1/settings/response');
  const [p, setP] = useState<ResponsePolicy | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => setP(data), [data]);
  if (!p) return <ErrorLine error={error} />;
  const save = async () => {
    try {
      await put('/v1/settings/response', {
        modeByRisk: p.modeByRisk,
        crownJewelsNeedApproval: p.crownJewelsNeedApproval,
        autoMinIncidentRisk: p.autoMinIncidentRisk,
        killSwitch: p.killSwitch,
        approvalExpiryMinutes: p.approvalExpiryMinutes,
      });
      setMsg('Saved. New actions follow this policy from now on.');
      setErr(null);
      reload();
    } catch (e) {
      setErr((e as Error).message);
    }
  };
  return (
    <Card title="Automatic response policy">
      <p className="muted small">
        Decides which response actions run on their own and which wait for a person. Analysts approve medium and high
        actions; critical ones need a SOC manager.
      </p>
      <fieldset disabled={!admin}>
        <label className={`kill ${p.killSwitch ? 'on' : ''}`}>
          <input
            type="checkbox"
            checked={p.killSwitch}
            onChange={(e) => setP({ ...p, killSwitch: e.target.checked })}
          />
          Kill switch: nothing runs automatically
        </label>
        <table className="grid compact">
          <thead>
            <tr>
              <th>Action risk</th>
              <th>Mode</th>
            </tr>
          </thead>
          <tbody>
            {LEVELS.map((l) => (
              <tr key={l}>
                <td>{l}</td>
                <td>
                  <select
                    value={p.modeByRisk[l]}
                    onChange={(e) => setP({ ...p, modeByRisk: { ...p.modeByRisk, [l]: e.target.value as 'auto' } })}
                  >
                    <option value="auto">automatic</option>
                    <option value="approval_required">needs approval</option>
                    <option value="manual">manual only</option>
                  </select>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <label>
          <input
            type="checkbox"
            checked={p.crownJewelsNeedApproval}
            onChange={(e) => setP({ ...p, crownJewelsNeedApproval: e.target.checked })}
          />{' '}
          Always ask before touching crown jewels (domain controllers, critical servers)
        </label>
        <label>
          Run automatically only when incident risk is at least{' '}
          <input
            type="number"
            min={0}
            max={100}
            value={p.autoMinIncidentRisk}
            onChange={(e) => setP({ ...p, autoMinIncidentRisk: Number(e.target.value) })}
            className="narrow"
          />
        </label>
        <label>
          Approval requests expire after{' '}
          <input
            type="number"
            min={5}
            max={1440}
            value={p.approvalExpiryMinutes}
            onChange={(e) => setP({ ...p, approvalExpiryMinutes: Number(e.target.value) })}
            className="narrow"
          />{' '}
          minutes
        </label>
        {admin && (
          <button className="primary" onClick={() => void save()}>
            Save policy
          </button>
        )}
      </fieldset>
      {!admin && <p className="muted small">Only an admin can change the policy.</p>}
      {msg && <p className="ok">{msg}</p>}
      <ErrorLine error={err} />
    </Card>
  );
}

function UsersCard() {
  const { data } = useData<{ items: { id: string; name: string; email: string; role: string }[] }>('/v1/users');
  return (
    <Card title="Team">
      <table className="grid compact">
        <tbody>
          {data?.items.map((u) => (
            <tr key={u.id}>
              <td>{u.name}</td>
              <td className="muted small">{u.email}</td>
              <td className="small">{u.role.replace('_', ' ')}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  );
}

interface Source {
  id: string;
  name: string;
  type: string;
  product: string | null;
  timezone: string | null;
  last_received_at: string | null;
  events: { normalized: number };
  api_keys: { id: string; prefix: string; created_at: string; last_used_at: string | null; revoked: boolean }[];
}

function SourcesCard() {
  const { data, reload } = useData<{ items: Source[] }>('/v1/sources');
  const [newKey, setNewKey] = useState<{ source: string; key: string } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const create = async (s: Source) => {
    try {
      const r = await post<{ key: string }>(`/v1/sources/${s.id}/keys`, {});
      setNewKey({ source: s.name, key: r.key });
      reload();
    } catch (e) {
      setErr((e as Error).message);
    }
  };
  const revoke = async (id: string) => {
    if (!confirm('Revoke this key? Collectors using it stop at once.')) return;
    await api(`/v1/keys/${id}`, { method: 'DELETE' }).catch((e: Error) => setErr(e.message));
    reload();
  };
  return (
    <Card title="Data sources and ingestion keys">
      {newKey && (
        <div className="secret">
          New key for {newKey.source}. Copy it now; it is not shown again.
          <code>{newKey.key}</code>
          <button className="link" onClick={() => setNewKey(null)}>
            I have copied it
          </button>
        </div>
      )}
      {data?.items.map((s) => (
        <div key={s.id} className="source">
          <div className="row">
            <b>{s.name}</b>
            <span className="muted small">
              {s.type} · {s.product} · {s.events.normalized} events · last {fmtTime(s.last_received_at)}
            </span>
            <button className="small" onClick={() => void create(s)}>
              New key
            </button>
          </div>
          <table className="grid compact">
            <tbody>
              {s.api_keys.map((k) => (
                <tr key={k.id} className={k.revoked ? 'muted' : ''}>
                  <td className="mono">{k.prefix}…</td>
                  <td className="small">created {fmtTime(k.created_at)}</td>
                  <td className="small">used {fmtTime(k.last_used_at)}</td>
                  <td>
                    {k.revoked ? (
                      'revoked'
                    ) : (
                      <button className="link small" onClick={() => void revoke(k.id)}>
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}
      <ErrorLine error={err} />
    </Card>
  );
}
