import type { SessionUser } from './types';

/**
 * API client. The access token lives in memory only; the refresh token is kept in sessionStorage so a page reload
 * in the same tab stays signed in, and closing the tab signs out. A 401 triggers one refresh (rotating the refresh
 * token) and a retry; if that fails the user is sent back to the login page.
 */
const REFRESH_KEY = 'tracea.refresh';
let access: string | null = null;
let refreshing: Promise<boolean> | null = null;
let onSignedOut: () => void = () => {};

/** In mock mode (VITE_MOCK=1, FE-02) every call is answered from a recording; see src/mock/server.ts. */
const send: typeof fetch =
  import.meta.env.VITE_MOCK === '1'
    ? async (input, init) => (await import('./mock/server')).mockFetch(input, init)
    : (input, init) => fetch(input, init);

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message);
  }
}

export function setSignedOutHandler(fn: () => void) {
  onSignedOut = fn;
}

async function raw(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has('content-type')) headers.set('content-type', 'application/json');
  if (access) headers.set('authorization', `Bearer ${access}`);
  return send(path, { ...init, headers });
}

async function refresh(): Promise<boolean> {
  const token = sessionStorage.getItem(REFRESH_KEY);
  if (!token) return false;
  refreshing ??= (async () => {
    try {
      const r = await send('/v1/auth/refresh', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ refresh_token: token }),
      });
      if (!r.ok) {
        sessionStorage.removeItem(REFRESH_KEY);
        return false;
      }
      const b = (await r.json()) as { access_token: string; refresh_token: string };
      access = b.access_token;
      sessionStorage.setItem(REFRESH_KEY, b.refresh_token);
      return true;
    } finally {
      refreshing = null;
    }
  })();
  return refreshing;
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  let r = await raw(path, init);
  if (r.status === 401 && (await refresh())) r = await raw(path, init);
  if (r.status === 401) {
    access = null;
    onSignedOut();
  }
  if (!r.ok) {
    let code = 'error';
    let message = `${r.status} ${r.statusText}`;
    try {
      const b = (await r.json()) as { error?: string; code?: string; message?: string };
      code = b.code ?? b.error ?? code;
      message = b.message ?? message;
    } catch {
      /* not JSON */
    }
    throw new ApiError(r.status, code, message);
  }
  if (r.status === 204) return undefined as T;
  return (await r.json()) as T;
}

/** Download a file the API serves behind sign-in (the browser cannot add the bearer token to a plain link). */
export async function download(path: string, fallbackName: string): Promise<void> {
  let r = await raw(path);
  if (r.status === 401 && (await refresh())) r = await raw(path);
  if (!r.ok) throw new ApiError(r.status, 'download_failed', `${r.status} ${r.statusText}`);
  const name = /filename="([^"]+)"/.exec(r.headers.get('content-disposition') ?? '')?.[1] ?? fallbackName;
  const url = URL.createObjectURL(await r.blob());
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export const post = <T>(path: string, body: unknown) => api<T>(path, { method: 'POST', body: JSON.stringify(body) });
export const put = <T>(path: string, body: unknown) => api<T>(path, { method: 'PUT', body: JSON.stringify(body) });
export const patch = <T>(path: string, body: unknown) => api<T>(path, { method: 'PATCH', body: JSON.stringify(body) });

export async function login(tenant: string, email: string, password: string): Promise<SessionUser> {
  const r = await send('/v1/auth/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ tenant, email, password }),
  });
  if (!r.ok) {
    const b = (await r.json().catch(() => ({}))) as { message?: string };
    throw new ApiError(r.status, 'login_failed', b.message ?? 'Sign-in failed');
  }
  const b = (await r.json()) as { access_token: string; refresh_token: string; user: SessionUser };
  access = b.access_token;
  sessionStorage.setItem(REFRESH_KEY, b.refresh_token);
  return b.user;
}

/** Restore a session after a reload. */
export async function resume(): Promise<SessionUser | null> {
  if (!access && !(await refresh())) return null;
  const me = await api<{ id: string; displayName: string; role: SessionUser['role']; tenant: { slug: string } }>(
    '/v1/auth/me',
  );
  return { id: me.id, name: me.displayName, role: me.role, tenant: me.tenant.slug };
}

export async function logout() {
  const token = sessionStorage.getItem(REFRESH_KEY);
  sessionStorage.removeItem(REFRESH_KEY);
  if (token)
    await raw('/v1/auth/logout', { method: 'POST', body: JSON.stringify({ refresh_token: token }) }).catch(() => {});
  access = null;
}
