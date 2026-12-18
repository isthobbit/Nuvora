import { useCallback, useEffect, useState } from 'react';
import { api, type Me } from './api';
import { Browser } from './components/Browser';
import { Login } from './components/Login';
import { Pair } from './components/Pair';

/** One-time pairing code from the QR link (#pair=…), kept out of history once read. */
function takePairToken(): string | null {
  const match = /^#pair=([A-Za-z0-9_-]{20,128})$/.exec(window.location.hash);
  if (!match) return null;
  window.history.replaceState(null, '', window.location.pathname + window.location.search);
  return match[1];
}

export default function App() {
  // undefined = still checking the session, null = signed out
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const [pairToken, setPairToken] = useState<string | null>(takePairToken);

  useEffect(() => {
    if (!pairToken) api.me().then(setMe, () => setMe(null));
  }, [pairToken]);

  const handleUnauthorized = useCallback(() => {
    api.forget();
    setMe(null);
  }, []);

  const handleLogout = useCallback(async () => {
    try {
      await api.logout();
    } finally {
      setMe(null);
    }
  }, []);

  if (pairToken)
    return (
      <Pair
        token={pairToken}
        onDone={(result) => {
          setPairToken(null);
          if (result) setMe(result);
        }}
      />
    );
  if (me === undefined) return <div className="center muted">Loading…</div>;
  if (me === null) return <Login onLogin={setMe} />;
  return <Browser me={me} onUnauthorized={handleUnauthorized} onLogout={handleLogout} />;
}
