import { createContext, useContext } from 'react';
import type { Role, SessionUser } from './types';

export const SessionContext = createContext<{ user: SessionUser; signOut: () => void } | null>(null);
export const useSession = () => {
  const s = useContext(SessionContext);
  if (!s) throw new Error('no session');
  return s;
};
const RANK: Record<Role, number> = { viewer: 0, analyst: 1, soc_manager: 2, admin: 3 };
export const atLeast = (role: Role, min: Role) => RANK[role] >= RANK[min];
