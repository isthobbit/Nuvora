import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { ApiError, type Me } from '../api';
import { useLocationState } from '../useLocationState';
import { Activity } from './Activity';
import { AlertsBanner } from './AlertsBanner';
import { Dashboard } from './Dashboard';
import { FolderView } from './FolderView';
import { ReauthProvider } from './Reauth';
import { SearchView } from './SearchView';
import { Security } from './Security';
import { Viewer, type ViewItem } from './Viewer';

type Props = { me: Me; onUnauthorized: () => void; onLogout: () => void };

/** App shell: top bar with search, and the dashboard / folder / search views. */
export function Browser({ me, onUnauthorized, onLogout }: Props) {
  const { rootId, path, q, view, navigate, search, open } = useLocationState();
  const [error, setError] = useState<string | null>(null);
  const [menu, setMenu] = useState(false);
  const [query, setQuery] = useState(q);
  const [viewer, setViewer] = useState<{ items: ViewItem[]; index: number } | null>(null);

  useEffect(() => {
    setQuery(q);
    setError(null);
    setMenu(false);
  }, [q, rootId, path, view]);

  const handleError = useCallback(
    (err: unknown) => {
      if (err instanceof ApiError && err.status === 401) onUnauthorized();
      else setError(err instanceof Error ? err.message : 'Something went wrong');
    },
    [onUnauthorized],
  );

  const openViewer = useCallback((items: ViewItem[], index: number) => setViewer({ items, index }), []);
  const closeViewer = useCallback(() => setViewer(null), []);
  const goHome = useCallback(() => navigate(null), [navigate]);

  function submitSearch(e: FormEvent) {
    e.preventDefault();
    const trimmed = query.trim();
    if (trimmed) search(trimmed);
  }

  return (
    <ReauthProvider>
      <div className="app">
        <header className="topbar">
          <button className="link brand" onClick={() => navigate(null)}>
            Nuvora
          </button>
          <form className="search" role="search" onSubmit={submitSearch}>
            <input
              type="search"
              placeholder="Search files"
              aria-label="Search files"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              maxLength={200}
            />
          </form>
          <div className="menu-wrap">
            <button
              className="secondary"
              aria-haspopup="menu"
              aria-expanded={menu}
              onClick={() => setMenu((m) => !m)}
              title={`Signed in as ${me.username}`}
            >
              {me.username} ▾
            </button>
            {menu && (
              <div className="menu card" role="menu">
                <button role="menuitem" className="secondary" onClick={() => open('security')}>
                  Security
                </button>
                <button role="menuitem" className="secondary" onClick={() => open('activity')}>
                  Activity
                </button>
                <button role="menuitem" className="secondary" onClick={onLogout}>
                  Sign out
                </button>
              </div>
            )}
          </div>
        </header>

        <main className="content">
          {error && (
            <p className="error" role="alert">
              {error}
            </p>
          )}
          {!view && <AlertsBanner onReview={() => open('activity')} />}
          {view === 'security' ? (
            <Security onError={handleError} />
          ) : view === 'activity' ? (
            <Activity onError={handleError} onBack={goHome} />
          ) : q ? (
            <SearchView q={q} onNavigate={navigate} onView={openViewer} onError={handleError} />
          ) : rootId === null ? (
            <Dashboard onNavigate={navigate} onView={openViewer} onError={handleError} />
          ) : (
            <FolderView
              rootId={rootId}
              path={path}
              onNavigate={navigate}
              onView={openViewer}
              onError={handleError}
              onUnauthorized={onUnauthorized}
            />
          )}
        </main>

        {viewer && <Viewer items={viewer.items} start={viewer.index} onClose={closeViewer} />}
      </div>
    </ReauthProvider>
  );
}
