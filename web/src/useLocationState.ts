import { useCallback, useEffect, useState } from 'react';

// Navigation lives in the query string (?root=1&path=a/b) so back/forward and
// bookmarks work without any server-side routing.

type Loc = { rootId: number | null; path: string };

function read(): Loc {
  const params = new URLSearchParams(window.location.search);
  const root = Number(params.get('root'));
  return {
    rootId: Number.isInteger(root) && root > 0 ? root : null,
    path: params.get('path') ?? '',
  };
}

export function useLocationState() {
  const [loc, setLoc] = useState<Loc>(read);

  useEffect(() => {
    const onPop = () => setLoc(read());
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  const navigate = useCallback((rootId: number | null, path = '') => {
    const params = new URLSearchParams();
    if (rootId !== null) params.set('root', String(rootId));
    if (path) params.set('path', path);
    const query = params.toString();
    window.history.pushState(null, '', query ? `?${query}` : window.location.pathname);
    setLoc({ rootId, path });
  }, []);

  return { ...loc, navigate };
}
