import { useCallback, useEffect, useState } from 'react';
import { api, type Me } from './api';
import { Browser } from './components/Browser';
import { Login } from './components/Login';

export default function App() {
  // undefined = still checking the session, null = signed out
  const [me, setMe] = useState<Me | null | undefined>(undefined);

  useEffect(() => {
    api.me().then(setMe, () => setMe(null));
  }, []);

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

  if (me === undefined) return <div className="center muted">Loading…</div>;
  if (me === null) return <Login onLogin={setMe} />;
  return <Browser me={me} onUnauthorized={handleUnauthorized} onLogout={handleLogout} />;
}
