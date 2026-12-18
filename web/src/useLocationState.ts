import { useCallback, useEffect, useState } from 'react';

// Navigation lives in the query string so back/forward and bookmarks work
// without server-side routing:  ?root=1&path=a/b   (folder)
//                               ?q=holiday         (search)
//                               (none)             (dashboard)

export type Loc = { rootId: number | null; path: string; q: string };

function read(): Loc {
  const params = new URLSearchParams(window.location.search);
  const rawRoot = params.get('root');
  const root = rawRoot === null ? NaN : Number(rawRoot);
  return {
    rootId: Number.isInteger(root) && root >= 0 ? root : null,
    path: params.get('path') ?? '',
    q: params.get('q') ?? '',
  };
}

export function useLocationState() {
  const [loc, setLoc] = useState<Loc>(read);

  useEffect(() => {
    const onPop = () => setLoc(read());
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  const go = useCallback((next: Loc) => {
    const params = new URLSearchParams();
    if (next.q) params.set('q', next.q);
    else if (next.rootId !== null) {
      params.set('root', String(next.rootId));
      if (next.path) params.set('path', next.path);
    }
    const query = params.toString();
    window.history.pushState(null, '', query ? `?${query}` : window.location.pathname);
    setLoc(next);
  }, []);

  const navigate = useCallback(
    (rootId: number | null, path = '') => go({ rootId, path, q: '' }),
    [go],
  );
  const search = useCallback((q: string) => go({ rootId: null, path: '', q }), [go]);

  return { ...loc, navigate, search };
}
