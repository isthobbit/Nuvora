import { createPasskey, getPasskey } from './webauthn';

// Typed client for the Nuvora API. The session lives in an HttpOnly cookie;
// the CSRF token is kept in memory only (never localStorage).

export type Me = {
  username: string;
  role: 'owner' | 'member';
  csrf_token: string;
  auth_method: string | null;
  reauth_expires_at: number | null;
};
export type Root = { id: number; name: string; access: 'read' | 'readwrite' | 'inbox' };
export type Media = 'image' | 'video' | 'audio';
export type Entry = {
  name: string;
  kind: 'dir' | 'file';
  size: number | null;
  modified: number;
  media: Media | null;
  thumb: boolean;
  inline: boolean;
};
export type Hit = Entry & { root_id: number; root_name: string; path: string };
export type Listing = {
  root_id: number;
  root_name: string;
  path: string;
  entries: Entry[];
  truncated: boolean;
};
export type RootStats = {
  id: number;
  name: string;
  files: number;
  bytes: number;
  images: number;
  videos: number;
  disk_total: number | null;
  disk_free: number | null;
};
export type Dashboard = {
  roots: RootStats[];
  recent_media: Hit[];
  recent_files: Hit[];
  indexed_at: number | null;
};
export type SortKey = 'name' | 'size' | 'modified';
export type Order = 'asc' | 'desc';
export type UploadResult = { name: string; size: number };

export type Device = {
  id: number;
  name: string;
  created_at: number;
  last_seen_at: number | null;
  passkeys: number;
  current: boolean;
};
export type SessionRow = {
  id: number;
  created_at: number;
  last_seen_at: number;
  ip: string | null;
  user_agent: string | null;
  auth_method: string | null;
  device_name: string | null;
  current: boolean;
};
export type Security = {
  totp_enabled: boolean;
  devices: Device[];
  sessions: SessionRow[];
  reauth_expires_at: number | null;
};
export type Pairing = { url: string; qr: string; expires_at: number; reachable: boolean };
export type TotpSetup = { handle: string; secret: string; uri: string; qr: string };
export type AuditEntry = {
  id: number;
  ts: number;
  username: string | null;
  ip: string | null;
  action: string;
  outcome: string;
  target: string | null;
  detail: string | null;
};
export type AuditPage = { entries: AuditEntry[]; next_before: number | null };
export type Alert = { id: number; ts: number; severity: 'info' | 'warning'; message: string };
type Options = { handle: string; options: Record<string, unknown> };

/** Server says: sign in again before this sensitive action. */
export const REAUTH_REQUIRED = 'reauth_required';
export const TOTP_REQUIRED = 'totp_required';

export const INBOX_ROOT_ID = 0;

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

let csrfToken: string | null = null;

function errorMessage(status: number, statusText: string, body: string): string {
  try {
    const parsed = JSON.parse(body);
    if (typeof parsed.detail === 'string') return parsed.detail;
  } catch {
    /* non-JSON error body */
  }
  return statusText || `Request failed (${status})`;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body) headers.set('Content-Type', 'application/json');
  const method = (init.method ?? 'GET').toUpperCase();
  if (method !== 'GET' && csrfToken) headers.set('X-CSRF-Token', csrfToken);

  const res = await fetch(path, { ...init, headers, credentials: 'same-origin' });
  if (!res.ok) throw new ApiError(res.status, errorMessage(res.status, res.statusText, await res.text()));
  return (res.status === 204 ? undefined : await res.json()) as T;
}

function remember(me: Me): Me {
  csrfToken = me.csrf_token;
  return me;
}

const qs = (params: Record<string, string>) => new URLSearchParams(params).toString();

// Always sends a JSON body (even `{}`) so the server's Content-Length check is satisfied.
const post = <T>(path: string, body: unknown = {}) =>
  request<T>(path, { method: 'POST', body: JSON.stringify(body) });

export const api = {
  me: () => request<Me>('/api/auth/me').then(remember),

  login: (username: string, password: string, totp?: string) =>
    request<Me>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password, totp: totp || null }),
    }).then(remember),

  passkeyLogin: async () => {
    const { handle, options } = await post<Options>('/api/auth/passkey/options');
    const credential = await getPasskey(options);
    return post<Me>('/api/auth/passkey/login', { handle, credential }).then(remember);
  },

  pair: (token: string, deviceName: string) =>
    post<Me>('/api/auth/pair', { token, device_name: deviceName }).then(remember),

  reauth: (password: string, totp?: string) =>
    post<Me>('/api/auth/reauth', { password, totp: totp || null }).then(remember),

  reauthPasskey: async () => {
    const { handle, options } = await post<Options>('/api/auth/reauth/passkey/options');
    const credential = await getPasskey(options);
    return post<Me>('/api/auth/reauth/passkey', { handle, credential }).then(remember);
  },

  security: () => request<Security>('/api/account/security'),

  registerPasskey: async (name: string) => {
    const { handle, options } = await post<Options>('/api/account/passkeys/options');
    const credential = await createPasskey(options);
    return post<Device>('/api/account/passkeys', { handle, credential, name });
  },

  revokeDevice: (id: number) => request<void>(`/api/account/devices/${id}`, { method: 'DELETE' }),
  revokeSession: (id: number) => request<void>(`/api/account/sessions/${id}`, { method: 'DELETE' }),
  createPairing: (deviceName: string) => post<Pairing>('/api/account/pairing', { device_name: deviceName }),
  totpSetup: () => post<TotpSetup>('/api/account/totp/setup'),
  totpEnable: (handle: string, code: string) => post<void>('/api/account/totp/enable', { handle, code }),
  totpDisable: () => request<void>('/api/account/totp', { method: 'DELETE' }),
  changePassword: (current: string, next: string) =>
    post<void>('/api/account/password', { current, new: next }),

  audit: (before?: number, action?: string) => {
    const params: Record<string, string> = {};
    if (before) params.before = String(before);
    if (action) params.action = action;
    return request<AuditPage>(`/api/audit?${qs(params)}`);
  },
  alerts: () => request<{ alerts: Alert[] }>('/api/alerts').then((r) => r.alerts),
  ackAlerts: (upTo: number) => post<void>('/api/alerts/ack', { up_to: upTo }),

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
    request<Listing>(`/api/roots/${rootId}/entries?${qs({ path, sort, order })}`),

  search: (q: string) => request<Hit[]>(`/api/search?${qs({ q })}`),

  dashboard: () => request<Dashboard>('/api/dashboard'),

  fileUrl: (rootId: number, path: string, inline = false) =>
    `/api/roots/${rootId}/file?${qs({ path, inline: inline ? '1' : '0' })}`,

  // `v` busts the browser cache when the file changes (thumbnails are cacheable).
  thumbUrl: (rootId: number, path: string, modified: number, size: 'thumb' | 'preview' = 'thumb') =>
    `/api/roots/${rootId}/thumb?${qs({ path, size, v: String(Math.floor(modified)) })}`,

  // XHR rather than fetch: fetch cannot report upload progress.
  upload: (file: File, onProgress: (fraction: number) => void): Promise<UploadResult> =>
    new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('POST', `/api/uploads?${qs({ filename: file.name })}`);
      xhr.withCredentials = true;
      if (csrfToken) xhr.setRequestHeader('X-CSRF-Token', csrfToken);
      xhr.setRequestHeader('Content-Type', 'application/octet-stream');
      xhr.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded / e.total);
      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) resolve(JSON.parse(xhr.responseText));
        else reject(new ApiError(xhr.status, errorMessage(xhr.status, xhr.statusText, xhr.responseText)));
      };
      xhr.onerror = () => reject(new ApiError(0, 'Network error. Is the laptop awake?'));
      xhr.send(file);
    }),
};
