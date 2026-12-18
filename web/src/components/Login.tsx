import { useState, type FormEvent } from 'react';
import { api, ApiError, TOTP_REQUIRED, type Me } from '../api';
import { passkeyErrorMessage, passkeysSupported } from '../webauthn';

export function Login({ onLogin }: { onLogin: (me: Me) => void }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [totp, setTotp] = useState('');
  const [needTotp, setNeedTotp] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onLogin(await api.login(username, password, needTotp ? totp : undefined));
    } catch (err) {
      if (err instanceof ApiError && err.message === TOTP_REQUIRED) {
        setNeedTotp(true);
      } else {
        setError(err instanceof ApiError ? err.message : 'Could not reach the laptop.');
        if (needTotp) setTotp('');
        else setPassword('');
      }
    } finally {
      setBusy(false);
    }
  }

  async function withPasskey() {
    setBusy(true);
    setError(null);
    try {
      onLogin(await api.passkeyLogin());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : passkeyErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="center">
      <form className="card login" onSubmit={submit}>
        <h1>Nuvora</h1>
        <p className="muted">Sign in to your laptop</p>
        {!needTotp && passkeysSupported() && (
          <>
            <button type="button" onClick={withPasskey} disabled={busy}>
              Sign in with a passkey
            </button>
            <p className="divider muted small">or use your password</p>
          </>
        )}
        {needTotp ? (
          <label>
            Code from your authenticator app
            <input
              inputMode="numeric"
              autoComplete="one-time-code"
              value={totp}
              onChange={(e) => setTotp(e.target.value)}
              maxLength={8}
              autoFocus
              required
            />
          </label>
        ) : (
          <>
            <label>
              Username
              <input
                autoComplete="username webauthn"
                autoCapitalize="none"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
              />
            </label>
            <label>
              Password
              <input
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </label>
          </>
        )}
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        <button type="submit" className={passkeysSupported() && !needTotp ? 'secondary' : ''} disabled={busy}>
          {busy ? 'Signing in…' : needTotp ? 'Verify' : 'Sign in'}
        </button>
        {needTotp && (
          <button
            type="button"
            className="link"
            onClick={() => {
              setNeedTotp(false);
              setTotp('');
              setPassword('');
            }}
          >
            Back
          </button>
        )}
      </form>
    </main>
  );
}
