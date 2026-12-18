// Typed client for the Nuvora API. The session lives in an HttpOnly cookie;
// the CSRF token is kept in memory only (never localStorage).

export type Me = { username: string; role: 'owner' | 'member'; csrf_token: string };
export type Root = { id: number; name: string; access: 'read' | 'readwrite' };
export type Entry = { name: string; kind: 'dir' | 'file'; size: number | null; modified: number };
export type Listing = {
  root_id: number;
  root_name: string;
  path: string;
  entries: Entry[];
  truncated: boolean;
};
export type SortKey = 'name' | 'size' | 'modified';
export type Order = 'asc' | 'desc';

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

let csrfToken: string | null = null;

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body) headers.set('Content-Type', 'application/json');
  const method = (init.method ?? 'GET').toUpperCase();
  if (method !== 'GET' && csrfToken) headers.set('X-CSRF-Token', csrfToken);

  const res = await fetch(path, { ...init, headers, credentials: 'same-origin' });
  if (!res.ok) {
    let message = res.statusText || 'Request failed';
    try {
      const body = await res.json();
      if (typeof body.detail === 'string') message = body.detail;
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, message);
  }
  return (res.status === 204 ? undefined : await res.json()) as T;
}

function remember(me: Me): Me {
  csrfToken = me.csrf_token;
  return me;
}

export const api = {
  me: () => request<Me>('/api/auth/me').then(remember),

  login: (username: string, password: string) =>
    request<Me>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }).then(remember),

  logout: async () => {
    try {
      await request<void>('/api/auth/logout', { method: 'POST' });
    } finally {
      csrfToken = null;
    }
  },

  forget: () => {
    csrfToken = null;
  },

  roots: () => request<Root[]>('/api/roots'),

  entries: (rootId: number, path: string, sort: SortKey, order: Order) =>
    request<Listing>(
      `/api/roots/${rootId}/entries?${new URLSearchParams({ path, sort, order })}`,
    ),

  fileUrl: (rootId: number, path: string, inline = false) =>
    `/api/roots/${rootId}/file?${new URLSearchParams({ path, inline: inline ? '1' : '0' })}`,
};
