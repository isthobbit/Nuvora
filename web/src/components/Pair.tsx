import { useState, type FormEvent } from 'react';
import { api, ApiError, type Me } from '../api';
import { guessDeviceName, passkeyErrorMessage, passkeysSupported } from '../webauthn';

type Props = { token: string; onDone: (me: Me | null) => void };

/** Landing page for the pairing QR code: https://laptop.ts.net/#pair=<one-time code> */
export function Pair({ token, onDone }: Props) {
  const [name, setName] = useState(guessDeviceName);
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function redeem(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const result = await api.pair(token, name.trim());
      setMe(result);
      if (!passkeysSupported()) onDone(result);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not reach the laptop.');
    } finally {
      setBusy(false);
    }
  }

  async function addPasskey() {
    setBusy(true);
    setError(null);
    try {
      await api.registerPasskey(name.trim());
      onDone(me);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : passkeyErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  if (me) {
    return (
      <main className="center">
        <div className="card login">
          <h1>Paired ✓</h1>
          <p>
            Signed in as <strong>{me.username}</strong>. Add a passkey so this device can sign in next time
            with your fingerprint, face or screen lock.
          </p>
          {error && (
            <p className="error" role="alert">
              {error}
            </p>
          )}
          <button onClick={addPasskey} disabled={busy}>
            Add a passkey
          </button>
          <button className="secondary" onClick={() => onDone(me)} disabled={busy}>
            Not now
          </button>
        </div>
      </main>
    );
  }

  return (
    <main className="center">
      <form className="card login" onSubmit={redeem}>
        <h1>Pair this device</h1>
        <p className="muted small">
          Only continue if you scanned this code from your own laptop just now. The code works once and
          expires in a few minutes.
        </p>
        <label>
          Device name
          <input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />
        </label>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        <button type="submit" disabled={busy}>
          {busy ? 'Pairing…' : 'Pair and sign in'}
        </button>
        <button type="button" className="link" onClick={() => onDone(null)}>
          Cancel
        </button>
      </form>
    </main>
  );
}
