/**
 * Security-critical logic with no React Native imports, so `npm test` can run it in Node:
 * pairing links, sign-in and token renewal, the offline lease, and the encrypted file format.
 */

export type Entry = {
  name: string;
  kind: 'dir' | 'file';
  size: number | null;
  modified: number;
  media: 'image' | 'video' | 'audio' | null;
  thumb: boolean;
  inline: boolean;
};
export type Root = { id: number; name: string; access: 'read' | 'readwrite' | 'inbox' };
export type Listing = { root_id: number; root_name: string; path: string; entries: Entry[]; truncated: boolean };
export type Unlocked = {
  access_token: string;
  expires_at: number;
  username: string;
  device_name: string;
  offline_days: number;
};
export type Paired = { device_id: number; device_name: string; device_secret: string };

/** The server can't be reached (or is failing): offline files stay usable. */
export class OfflineError extends Error {}
/** The server no longer knows this phone: everything stored on it must be wiped. */
export class RevokedError extends Error {}
export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

// ---- pairing link ----------------------------------------------------------------------

/** Parse the QR code's `https://host/#pair=token`. Null for anything else. */
export function parsePairingUrl(text: string): { server: string; token: string } | null {
  const m = /^https:\/\/([a-z0-9.-]+(?::\d{1,5})?)\/?#pair=([A-Za-z0-9_-]{20,128})$/i.exec(text.trim());
  return m ? { server: `https://${m[1].toLowerCase()}`, token: m[2] } : null;
}

// ---- offline lease ---------------------------------------------------------------------

const DAY = 86_400;

/** Whether offline files may still be opened without reaching the server first. */
export function leaseState(
  lastContact: number,
  offlineDays: number,
  now: number,
): 'valid' | 'expired' | 'clock' {
  if (now < lastContact - DAY) return 'clock'; // clock set back: ask for a connection, don't wipe
  return now - lastContact > offlineDays * DAY ? 'expired' : 'valid';
}

// ---- API client ------------------------------------------------------------------------

type Fetch = (url: string, init?: any) => Promise<any>;

export async function call(
  fetchImpl: Fetch,
  url: string,
  init: { method?: string; headers?: Record<string, string>; json?: unknown; signal?: AbortSignal },
  timeoutMs: number,
): Promise<any> {
  const ctl = new AbortController();
  const abort = () => ctl.abort();
  if (init.signal?.aborted) ctl.abort();
  init.signal?.addEventListener('abort', abort);
  const timer = setTimeout(abort, timeoutMs);
  try {
    const { json, signal: _outer, ...rest } = init;
    const res = await fetchImpl(url, {
      ...rest,
      signal: ctl.signal,
      credentials: 'omit',
      headers: { ...rest.headers, ...(json === undefined ? {} : { 'Content-Type': 'application/json' }) },
      body: json === undefined ? undefined : JSON.stringify(json),
    });
    // Read the body inside the timeout too: a stalled download must not hang forever.
    const body = new Uint8Array(await res.arrayBuffer());
    return { status: res.status as number, headers: res.headers, body };
  } catch {
    if (init.signal?.aborted) throw new Error('Cancelled');
    throw new OfflineError("Can't reach your laptop");
  } finally {
    clearTimeout(timer);
    init.signal?.removeEventListener('abort', abort);
  }
}

function parse(res: { status: number; body: Uint8Array }): any {
  let data: any = null;
  try {
    data = res.body.length ? JSON.parse(new TextDecoder().decode(res.body)) : null;
  } catch {
    // handled below
  }
  if (res.status >= 500) throw new OfflineError('Nuvora on your laptop is not responding');
  if (res.status >= 400) {
    const detail = typeof data?.detail === 'string' ? data.detail : `Error ${res.status}`;
    throw new ApiError(res.status, detail);
  }
  return data;
}

export async function pairDevice(fetchImpl: Fetch, server: string, token: string): Promise<Paired> {
  return parse(await call(fetchImpl, `${server}/api/app/pair`, { method: 'POST', json: { token } }, 15_000));
}

const RENEW_IDLE_MS = 20 * 60_000; // the server ends sessions after 30 idle minutes

export class Api {
  readonly server: string;
  private secret: string;
  private fetchImpl: Fetch;
  private onUnlocked: (u: Unlocked) => void;
  private token: string | null = null;
  private expiresAt = 0;
  private lastUsed = 0;
  private renewing: Promise<Unlocked> | null = null;
  private closed = false;

  constructor(server: string, secret: string, fetchImpl: Fetch, onUnlocked: (u: Unlocked) => void = () => {}) {
    this.server = server;
    this.secret = secret;
    this.fetchImpl = fetchImpl;
    this.onUnlocked = onUnlocked;
  }

  /**
   * Trade the device secret for a session. Concurrent callers share one request, because
   * each unlock ends the previous session on the server.
   */
  unlock(): Promise<Unlocked> {
    this.renewing ??= this.doUnlock().finally(() => (this.renewing = null));
    return this.renewing;
  }

  private async doUnlock(): Promise<Unlocked> {
    if (this.closed) throw new Error('Locked');
    try {
      const u: Unlocked = parse(
        await call(
          this.fetchImpl,
          `${this.server}/api/app/unlock`,
          { method: 'POST', json: { device_secret: this.secret } },
          10_000,
        ),
      );
      if (this.closed) throw new Error('Locked');
      this.token = u.access_token;
      this.expiresAt = u.expires_at * 1000;
      this.lastUsed = Date.now();
      this.onUnlocked(u);
      return u;
    } catch (e) {
      // Only these two exact answers mean "wipe". Any other failure keeps the files.
      if (e instanceof ApiError && e.status === 401 && /^device_(revoked|unknown)$/.test(e.message)) {
        throw new RevokedError('This phone was removed from Nuvora');
      }
      throw e;
    }
  }

  /** Make sure the token is good before handing it to an image or video component. */
  async ensure(): Promise<void> {
    const now = Date.now();
    if (!this.token || now > this.expiresAt - 60_000 || now - this.lastUsed > RENEW_IDLE_MS) {
      await this.unlock();
    }
    this.lastUsed = Date.now();
  }

  headers(): Record<string, string> {
    return this.token ? { Authorization: `Bearer ${this.token}` } : {};
  }

  private async raw(path: string, init: Parameters<typeof call>[2] = {}, timeoutMs = 30_000) {
    await this.ensure();
    const send = () =>
      call(this.fetchImpl, this.server + path, { ...init, headers: { ...init.headers, ...this.headers() } }, timeoutMs);
    const used = this.token;
    let res = await send();
    if (res.status === 401) {
      if (this.token === used) await this.unlock(); // else another request already renewed it
      res = await send();
    }
    return res;
  }

  async roots(): Promise<Root[]> {
    return parse(await this.raw('/api/roots'));
  }

  async entries(rootId: number, path: string): Promise<Listing> {
    return parse(await this.raw(`/api/roots/${rootId}/entries?${qs({ path })}`));
  }

  fileUrl(rootId: number, path: string): string {
    return `${this.server}/api/roots/${rootId}/file?${qs({ path, inline: 'true' })}`;
  }

  thumbUrl(rootId: number, path: string, modified: number, size: 'thumb' | 'preview'): string {
    return `${this.server}/api/roots/${rootId}/thumb?${qs({ path, size, v: String(Math.floor(modified)) })}`;
  }

  /** Reads a file piece by piece, failing if it changes on the laptop meanwhile. */
  rangeReader(rootId: number, path: string, size: number, signal?: AbortSignal) {
    let etag: string | null = null;
    const url = `/api/roots/${rootId}/file?${qs({ path })}`;
    return async (start: number, length: number): Promise<Uint8Array> => {
      const res = await this.raw(url, { signal, headers: { Range: `bytes=${start}-${start + length - 1}` } }, 120_000);
      if (res.status !== 206) {
        if (res.status === 200 || res.status === 416) throw new Error('The file changed on the laptop. Try again.');
        parse(res);
      }
      const total = /\/(\d+)$/.exec(res.headers.get('content-range') ?? '')?.[1];
      const tag = res.headers.get('etag');
      if (Number(total) !== size || (etag !== null && tag !== etag) || res.body.length !== length) {
        throw new Error('The file changed on the laptop. Try again.');
      }
      etag = tag;
      return res.body;
    };
  }

  async unpair(): Promise<void> {
    parse(await this.raw('/api/app/unpair', { method: 'POST' }));
  }

  /** Forget the secret and token, and end the server session (best effort). */
  close(): void {
    const headers = this.headers();
    if (this.token) {
      call(this.fetchImpl, `${this.server}/api/app/lock`, { method: 'POST', headers }, 5_000).catch(() => {});
    }
    this.closed = true;
    this.token = null;
    this.secret = '';
  }
}

function qs(params: Record<string, string>): string {
  return Object.entries(params)
    .map(([k, v]) => `${k}=${encodeURIComponent(v)}`)
    .join('&');
}

// ---- encrypted file format -------------------------------------------------------------
//
// A file is a series of AES-256-GCM records: nonce (12) | ciphertext | tag (16), each over
// up to CHUNK bytes. The authenticated data binds every record to its file, position and
// the total size, so records can't be reordered, swapped between files or cut off.

export const CHUNK = 1024 * 1024;
export const OVERHEAD = 12 + 16;

export interface Cipher {
  seal(plain: Uint8Array, aad: Uint8Array): Promise<Uint8Array>;
  open(record: Uint8Array, aad: Uint8Array): Promise<Uint8Array>;
}

const aad = (id: string, index: number, size: number) => new TextEncoder().encode(`nuvora1|${id}|${index}|${size}`);
const chunks = (size: number) => Math.max(1, Math.ceil(size / CHUNK)); // empty files get one empty record

export async function encryptStream(
  cipher: Cipher,
  id: string,
  size: number,
  read: (start: number, length: number) => Promise<Uint8Array>,
  write: (record: Uint8Array) => Promise<void>,
  onProgress: (fraction: number) => void = () => {},
): Promise<void> {
  const n = chunks(size);
  for (let i = 0; i < n; i++) {
    const length = Math.min(CHUNK, size - i * CHUNK);
    const plain = length > 0 ? await read(i * CHUNK, length) : new Uint8Array(0);
    await write(await cipher.seal(plain, aad(id, i, size)));
    onProgress((i + 1) / n);
  }
}

export async function decryptStream(
  cipher: Cipher,
  id: string,
  size: number,
  readNext: (length: number) => Promise<Uint8Array>,
  write: (plain: Uint8Array) => Promise<void>,
): Promise<void> {
  const n = chunks(size);
  for (let i = 0; i < n; i++) {
    const length = Math.min(CHUNK, size - i * CHUNK);
    const record = await readNext(length + OVERHEAD);
    if (record.length !== length + OVERHEAD) throw new Error('The saved copy is damaged');
    await write(await cipher.open(record, aad(id, i, size)));
  }
}

// ---- small helpers ---------------------------------------------------------------------

export function formatSize(bytes: number | null): string {
  if (bytes === null) return '';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let n = bytes;
  let u = 0;
  while (n >= 1024 && u < units.length - 1) {
    n /= 1024;
    u++;
  }
  return `${u === 0 || n >= 100 ? Math.round(n) : n.toFixed(1)} ${units[u]}`;
}

export const joinPath = (dir: string, name: string) => (dir ? `${dir}/${name}` : name);
