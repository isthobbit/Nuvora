import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, ApiError, type Pairing, type Security as SecurityData, type TotpSetup } from '../api';
import { formatAgo, formatDate } from '../format';
import { guessDeviceName, passkeyErrorMessage, passkeysSupported } from '../webauthn';
import { ReauthCancelled, useReauth } from './Reauth';

type Props = { onError: (err: unknown) => void };

const METHOD: Record<string, string> = {
  password: 'password',
  'password+totp': 'password + code',
  passkey: 'passkey',
  pairing: 'QR pairing',
};

function describeAgent(ua: string | null): string {
  if (!ua) return 'Unknown browser';
  const os = /iPhone|iPad/.test(ua)
    ? 'iOS'
    : /Android/.test(ua)
      ? 'Android'
      : /Windows/.test(ua)
        ? 'Windows'
        : /Mac OS/.test(ua)
          ? 'macOS'
          : /Linux/.test(ua)
            ? 'Linux'
            : '';
  const browser = /Edg\//.test(ua)
    ? 'Edge'
    : /Firefox\//.test(ua)
      ? 'Firefox'
      : /Chrome\//.test(ua)
        ? 'Chrome'
        : /Safari\//.test(ua)
          ? 'Safari'
          : 'Browser';
  return os ? `${browser} on ${os}` : browser;
}

export function Security({ onError }: Props) {
  const withReauth = useReauth();
  const [data, setData] = useState<SecurityData | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(() => api.security().then(setData, onError), [onError]);
  useEffect(() => {
    load();
  }, [load]);

  /** Run a sensitive action with re-auth, then refresh. Cancelling re-auth is not an error. */
  const run = useCallback(
    async (action: () => Promise<unknown>, done?: string) => {
      setNotice(null);
      try {
        await withReauth(action);
        if (done) setNotice(done);
        await load();
      } catch (err) {
        if (err instanceof ReauthCancelled) return;
        if (err instanceof ApiError) onError(err);
        else setNotice(passkeyErrorMessage(err));
      }
    },
    [withReauth, load, onError],
  );

  if (data === null) return <p className="muted">Loading…</p>;

  return (
    <div className="security">
      <h1 className="page-title">Security</h1>
      {notice && <p className="notice">{notice}</p>}

      <PairPhone onError={onError} />

      <section className="card panel">
        <div className="section-head">
          <h2>Devices &amp; passkeys</h2>
          {passkeysSupported() && (
            <button
              className="secondary"
              onClick={() => run(() => api.registerPasskey(guessDeviceName()), 'Passkey added.')}
            >
              Add passkey here
            </button>
          )}
        </div>
        {data.devices.length === 0 ? (
          <p className="muted small">
            No devices yet. Pair a phone or add a passkey to sign in without a password.
          </p>
        ) : (
          <ul className="rows">
            {data.devices.map((d) => (
              <li key={d.id}>
                <div>
                  <strong>{d.name}</strong> {d.current && <span className="badge">this device</span>}
                  <div className="muted small">
                    {d.passkeys} passkey{d.passkeys === 1 ? '' : 's'} · added {formatDate(d.created_at)}
                    {d.last_seen_at ? ` · active ${formatAgo(d.last_seen_at)}` : ''}
                  </div>
                </div>
                <button
                  className="secondary danger"
                  onClick={() =>
                    window.confirm(`Remove ${d.name}? Its passkeys stop working and it is signed out.`) &&
                    run(() => api.revokeDevice(d.id), `${d.name} removed.`)
                  }
                >
                  Remove
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <Totp enabled={data.totp_enabled} run={run} />

      <section className="card panel">
        <h2>Signed-in sessions</h2>
        <ul className="rows">
          {data.sessions.map((s) => (
            <li key={s.id}>
              <div>
                <strong>{s.device_name ?? describeAgent(s.user_agent)}</strong>{' '}
                {s.current && <span className="badge">this session</span>}
                <div className="muted small">
                  {s.ip ?? 'unknown address'} · {METHOD[s.auth_method ?? ''] ?? 'signed in'} · active{' '}
                  {formatAgo(s.last_seen_at)}
                </div>
              </div>
              {!s.current && (
                <button
                  className="secondary"
                  onClick={() => run(() => api.revokeSession(s.id), 'Signed out.')}
                >
                  Sign out
                </button>
              )}
            </li>
          ))}
        </ul>
      </section>

      <ChangePassword run={run} />
    </div>
  );
}

function PairPhone({ onError }: Props) {
  const withReauth = useReauth();
  const [name, setName] = useState('Phone');
  const [pairing, setPairing] = useState<Pairing | null>(null);
  const [now, setNow] = useState(() => Date.now() / 1000);

  useEffect(() => {
    if (!pairing) return;
    const timer = window.setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => window.clearInterval(timer);
  }, [pairing]);

  async function create(e: FormEvent) {
    e.preventDefault();
    try {
      setPairing(await withReauth(() => api.createPairing(name.trim())));
      setNow(Date.now() / 1000);
    } catch (err) {
      if (!(err instanceof ReauthCancelled)) onError(err);
    }
  }

  const left = pairing ? Math.max(0, Math.round(pairing.expires_at - now)) : 0;

  return (
    <section className="card panel">
      <h2>Pair a phone</h2>
      {pairing && left > 0 ? (
        <div className="pairing">
          <img src={pairing.qr} alt="Pairing QR code" width={220} height={220} />
          <div>
            <p>Scan with the phone's camera. The code signs in once, as you.</p>
            {!pairing.reachable && (
              <p className="error small">
                This address only works on this laptop. Open Nuvora through your Tailscale address (or set
                NUVORA_PUBLIC_URL) so the phone can reach it.
              </p>
            )}
            <p className="muted small">
              Expires in {Math.floor(left / 60)}:{String(left % 60).padStart(2, '0')}. Don't share or
              screenshot it.
            </p>
            <button className="secondary" onClick={() => setPairing(null)}>
              Hide code
            </button>
          </div>
        </div>
      ) : (
        <form className="inline-form" onSubmit={create}>
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            maxLength={64}
            aria-label="Device name"
          />
          <button type="submit">Show QR code</button>
        </form>
      )}
    </section>
  );
}

type Run = (action: () => Promise<unknown>, done?: string) => Promise<void>;

function Totp({ enabled, run }: { enabled: boolean; run: Run }) {
  const withReauth = useReauth();
  const [setup, setSetup] = useState<TotpSetup | null>(null);
  const [code, setCode] = useState('');
  const [error, setError] = useState<string | null>(null);

  async function start() {
    setError(null);
    try {
      setSetup(await withReauth(() => api.totpSetup()));
    } catch (err) {
      if (!(err instanceof ReauthCancelled)) setError(err instanceof Error ? err.message : 'Failed');
    }
  }

  async function confirm(e: FormEvent) {
    e.preventDefault();
    if (!setup) return;
    setError(null);
    try {
      await withReauth(() => api.totpEnable(setup.handle, code));
      setSetup(null);
      setCode('');
      await run(async () => undefined, 'Authenticator-app codes are on.');
    } catch (err) {
      if (!(err instanceof ReauthCancelled)) setError(err instanceof Error ? err.message : 'Failed');
    }
  }

  return (
    <section className="card panel">
      <h2>Authenticator app</h2>
      {enabled ? (
        <div className="section-head">
          <p className="small">
            <span className="badge ok">On</span> Password sign-in also asks for a 6-digit code.
          </p>
          <button
            className="secondary danger"
            onClick={() =>
              window.confirm('Turn off authenticator-app codes?') &&
              run(() => api.totpDisable(), 'Authenticator-app codes are off.')
            }
          >
            Turn off
          </button>
        </div>
      ) : setup ? (
        <form className="pairing" onSubmit={confirm}>
          <img src={setup.qr} alt="Authenticator QR code" width={200} height={200} />
          <div className="stack">
            <p className="small">
              Scan with an authenticator app (Microsoft Authenticator, Google Authenticator, 1Password…), or
              enter this key: <code className="secret">{setup.secret}</code>
            </p>
            <label>
              6-digit code
              <input
                inputMode="numeric"
                autoComplete="one-time-code"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                maxLength={8}
                required
              />
            </label>
            {error && <p className="error small">{error}</p>}
            <div className="row">
              <button type="button" className="secondary" onClick={() => setSetup(null)}>
                Cancel
              </button>
              <button type="submit">Turn on</button>
            </div>
          </div>
        </form>
      ) : (
        <div className="section-head">
          <p className="muted small">
            Ask for a code from your phone whenever someone signs in with your password.
          </p>
          <button className="secondary" onClick={start}>
            Set up
          </button>
        </div>
      )}
      {!setup && error && <p className="error small">{error}</p>}
    </section>
  );
}

function ChangePassword({ run }: { run: Run }) {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [repeat, setRepeat] = useState('');
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (next !== repeat) {
      setError("The new passwords don't match.");
      return;
    }
    await run(() => api.changePassword(current, next), 'Password changed. Other sessions were signed out.');
    setCurrent('');
    setNext('');
    setRepeat('');
  }

  return (
    <section className="card panel">
      <h2>Password</h2>
      <form className="stack narrow" onSubmit={submit}>
        <input
          type="password"
          autoComplete="current-password"
          placeholder="Current password"
          aria-label="Current password"
          value={current}
          onChange={(e) => setCurrent(e.target.value)}
          required
        />
        <input
          type="password"
          autoComplete="new-password"
          placeholder="New password (12+ characters)"
          aria-label="New password"
          minLength={12}
          value={next}
          onChange={(e) => setNext(e.target.value)}
          required
        />
        <input
          type="password"
          autoComplete="new-password"
          placeholder="Repeat new password"
          aria-label="Repeat new password"
          minLength={12}
          value={repeat}
          onChange={(e) => setRepeat(e.target.value)}
          required
        />
        {error && <p className="error small">{error}</p>}
        <button type="submit">Change password</button>
      </form>
    </section>
  );
}
