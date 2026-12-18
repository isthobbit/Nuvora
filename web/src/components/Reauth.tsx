import {
  createContext,
  useCallback,
  useContext,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from 'react';
import { api, ApiError, REAUTH_REQUIRED, TOTP_REQUIRED } from '../api';
import { passkeyErrorMessage, passkeysSupported } from '../webauthn';

type WithReauth = <T>(action: () => Promise<T>) => Promise<T>;

const ReauthContext = createContext<WithReauth>((action) => action());

/** Run `action`; if the server wants a fresh sign-in first, ask for it and retry once. */
export const useReauth = () => useContext(ReauthContext);

export class ReauthCancelled extends Error {
  constructor() {
    super('Cancelled');
  }
}

export function ReauthProvider({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const pending = useRef<{ resolve: () => void; reject: (e: Error) => void } | null>(null);

  const withReauth = useCallback<WithReauth>(async (action) => {
    try {
      return await action();
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 403 && err.message === REAUTH_REQUIRED)) throw err;
    }
    await new Promise<void>((resolve, reject) => {
      pending.current = { resolve, reject };
      setOpen(true);
    });
    return action();
  }, []);

  const finish = (ok: boolean) => {
    setOpen(false);
    if (ok) pending.current?.resolve();
    else pending.current?.reject(new ReauthCancelled());
    pending.current = null;
  };

  return (
    <ReauthContext.Provider value={withReauth}>
      {children}
      {open && <ReauthDialog onDone={() => finish(true)} onCancel={() => finish(false)} />}
    </ReauthContext.Provider>
  );
}

function ReauthDialog({ onDone, onCancel }: { onDone: () => void; onCancel: () => void }) {
  const [password, setPassword] = useState('');
  const [totp, setTotp] = useState('');
  const [needTotp, setNeedTotp] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function withPassword(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.reauth(password, needTotp ? totp : undefined);
      onDone();
    } catch (err) {
      if (err instanceof ApiError && err.message === TOTP_REQUIRED) setNeedTotp(true);
      else setError(err instanceof Error ? err.message : 'Failed');
    } finally {
      setBusy(false);
    }
  }

  async function withPasskey() {
    setBusy(true);
    setError(null);
    try {
      await api.reauthPasskey();
      onDone();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : passkeyErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="reauth-title">
      <form className="card modal" onSubmit={withPassword}>
        <h2 id="reauth-title">Confirm it's you</h2>
        <p className="muted small">This is a sensitive action, so Nuvora needs you to sign in again.</p>
        {passkeysSupported() && (
          <button type="button" onClick={withPasskey} disabled={busy}>
            Use a passkey
          </button>
        )}
        <label>
          Password
          <input
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoFocus
            required
          />
        </label>
        {needTotp && (
          <label>
            Code from your authenticator app
            <input
              inputMode="numeric"
              autoComplete="one-time-code"
              value={totp}
              onChange={(e) => setTotp(e.target.value)}
              maxLength={8}
              required
            />
          </label>
        )}
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        <div className="row">
          <button type="button" className="secondary" onClick={onCancel}>
            Cancel
          </button>
          <button type="submit" disabled={busy}>
            Confirm
          </button>
        </div>
      </form>
    </div>
  );
}
