import { useEffect, useState } from 'react';
import { NavLink, Navigate, Route, Routes, useNavigate } from 'react-router-dom';
import { logout, resume, setSignedOutHandler } from './api';
import { useData } from './hooks';
import { ActionsPage } from './pages/Actions';
import { AuditPage } from './pages/Audit';
import { IncidentPage } from './pages/Incident';
import { IncidentsPage } from './pages/Incidents';
import { LoginPage } from './pages/Login';
import { SettingsPage } from './pages/Settings';
import { SessionContext, atLeast } from './session';
import type { ResponseAction, SessionUser } from './types';

export function App() {
  const [user, setUser] = useState<SessionUser | null>(null);
  const [checking, setChecking] = useState(true);
  const nav = useNavigate();

  useEffect(() => {
    setSignedOutHandler(() => setUser(null));
    resume()
      .then(setUser)
      .catch(() => setUser(null))
      .finally(() => setChecking(false));
  }, []);

  if (checking) return <div className="splash">TRACEA</div>;
  if (!user) return <LoginPage onSignedIn={setUser} />;

  const signOut = () => {
    void logout().then(() => {
      setUser(null);
      nav('/');
    });
  };
  return (
    <SessionContext.Provider value={{ user, signOut }}>
      <div className="shell">
        <Nav user={user} signOut={signOut} />
        <main>
          <Routes>
            <Route path="/" element={<Navigate to="/incidents" replace />} />
            <Route path="/incidents" element={<IncidentsPage />} />
            <Route path="/incidents/:id/*" element={<IncidentPage />} />
            <Route path="/approvals" element={<ActionsPage approvals />} />
            <Route path="/actions" element={<ActionsPage />} />
            {atLeast(user.role, 'soc_manager') && <Route path="/audit" element={<AuditPage />} />}
            <Route path="/settings" element={<SettingsPage />} />
            <Route path="*" element={<p className="muted">Page not found.</p>} />
          </Routes>
        </main>
      </div>
    </SessionContext.Provider>
  );
}

function Nav({ user, signOut }: { user: SessionUser; signOut: () => void }) {
  const pending = useData<{ items: ResponseAction[] }>('/v1/actions?status=awaiting_approval&limit=500', 15000);
  const n = pending.data?.items.length ?? 0;
  return (
    <nav className="side">
      <div className="brand">
        TRACEA<small>{user.tenant}</small>
      </div>
      <NavLink to="/incidents">Incidents</NavLink>
      <NavLink to="/approvals">Approvals {n > 0 && <span className="count">{n}</span>}</NavLink>
      <NavLink to="/actions">Response log</NavLink>
      {atLeast(user.role, 'soc_manager') && <NavLink to="/audit">Audit</NavLink>}
      <NavLink to="/settings">Settings</NavLink>
      <div className="me">
        <div>{user.name}</div>
        <small>{user.role.replace('_', ' ')}</small>
        <button className="link" onClick={signOut}>
          Sign out
        </button>
      </div>
    </nav>
  );
}
