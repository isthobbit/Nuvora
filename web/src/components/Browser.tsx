import { useCallback, useEffect, useState } from 'react';
import { api, ApiError, type Listing, type Me, type Order, type Root, type SortKey } from '../api';
import { formatDate, formatSize, isPreviewable, joinPath } from '../format';
import { useLocationState } from '../useLocationState';

type Props = { me: Me; onUnauthorized: () => void; onLogout: () => void };

export function Browser({ me, onUnauthorized, onLogout }: Props) {
  const { rootId, path, navigate } = useLocationState();
  const [roots, setRoots] = useState<Root[] | null>(null);
  const [listing, setListing] = useState<Listing | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [sort, setSort] = useState<SortKey>('name');
  const [order, setOrder] = useState<Order>('asc');

  const handleError = useCallback(
    (err: unknown) => {
      if (err instanceof ApiError && err.status === 401) onUnauthorized();
      else setError(err instanceof Error ? err.message : 'Something went wrong');
    },
    [onUnauthorized],
  );

  useEffect(() => {
    api.roots().then(setRoots, handleError);
  }, [handleError]);

  useEffect(() => {
    setError(null);
    if (rootId === null) {
      setListing(null);
      return;
    }
    let cancelled = false;
    api.entries(rootId, path, sort, order).then(
      (l) => !cancelled && setListing(l),
      (e) => !cancelled && handleError(e),
    );
    return () => {
      cancelled = true;
    };
  }, [rootId, path, sort, order, handleError]);

  const crumbs = path ? path.split('/') : [];

  return (
    <div className="app">
      <header className="topbar">
        <button className="link brand" onClick={() => navigate(null)}>
          Nuvora
        </button>
        <span className="muted user">{me.username}</span>
        <button className="secondary" onClick={onLogout}>
          Sign out
        </button>
      </header>

      <main className="content">
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}

        {rootId === null ? (
          <section>
            <h2>Shared folders</h2>
            {roots === null ? (
              <p className="muted">Loading…</p>
            ) : roots.length === 0 ? (
              <p className="muted">
                Nothing is shared yet. On the laptop, run <code>nuvora root add</code> and{' '}
                <code>nuvora grant</code>.
              </p>
            ) : (
              <div className="grid">
                {roots.map((r) => (
                  <button key={r.id} className="card root" onClick={() => navigate(r.id)}>
                    <span className="icon" aria-hidden>
                      📁
                    </span>
                    {r.name}
                  </button>
                ))}
              </div>
            )}
          </section>
        ) : (
          <section>
            <nav className="crumbs" aria-label="Breadcrumb">
              <button className="link" onClick={() => navigate(null)}>
                Home
              </button>
              <span>/</span>
              <button className="link" onClick={() => navigate(rootId)}>
                {listing?.root_name ?? '…'}
              </button>
              {crumbs.map((c, i) => (
                <span key={i} className="crumb">
                  <span>/</span>
                  <button
                    className="link"
                    onClick={() => navigate(rootId, crumbs.slice(0, i + 1).join('/'))}
                  >
                    {c}
                  </button>
                </span>
              ))}
            </nav>

            <div className="toolbar">
              <label>
                Sort
                <select value={sort} onChange={(e) => setSort(e.target.value as SortKey)}>
                  <option value="name">Name</option>
                  <option value="size">Size</option>
                  <option value="modified">Date</option>
                </select>
              </label>
              <button
                className="secondary"
                onClick={() => setOrder(order === 'asc' ? 'desc' : 'asc')}
                aria-label="Toggle sort order"
              >
                {order === 'asc' ? '↑' : '↓'}
              </button>
            </div>

            {listing === null ? (
              <p className="muted">Loading…</p>
            ) : listing.entries.length === 0 ? (
              <p className="muted">This folder is empty.</p>
            ) : (
              <ul className="entries">
                {listing.entries.map((e) => {
                  const entryPath = joinPath(listing.path, e.name);
                  return (
                    <li key={e.name} className="entry">
                      {e.kind === 'dir' ? (
                        <button className="link name" onClick={() => navigate(rootId, entryPath)}>
                          <span className="icon" aria-hidden>
                            📁
                          </span>
                          {e.name}
                        </button>
                      ) : (
                        <span className="name">
                          <span className="icon" aria-hidden>
                            📄
                          </span>
                          {isPreviewable(e.name) ? (
                            <a href={api.fileUrl(rootId, entryPath, true)} target="_blank" rel="noopener noreferrer">
                              {e.name}
                            </a>
                          ) : (
                            e.name
                          )}
                        </span>
                      )}
                      <span className="meta muted">
                        {formatSize(e.size)} {e.kind === 'file' && '·'} {formatDate(e.modified)}
                      </span>
                      {e.kind === 'file' && (
                        <a className="download" href={api.fileUrl(rootId, entryPath)} download>
                          Download
                        </a>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
            {listing?.truncated && (
              <p className="muted">Showing the first {listing.entries.length} items.</p>
            )}
          </section>
        )}
      </main>
    </div>
  );
}
