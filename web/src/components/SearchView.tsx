import { useEffect, useState } from 'react';
import { api, type Hit } from '../api';
import { formatDate, formatSize, iconFor } from '../format';
import type { ViewItem } from './Viewer';

type Props = {
  q: string;
  onNavigate: (rootId: number, path?: string) => void;
  onView: (items: ViewItem[], index: number) => void;
  onError: (err: unknown) => void;
};

function parentOf(path: string): string {
  return path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '';
}

export function SearchView({ q, onNavigate, onView, onError }: Props) {
  const [hits, setHits] = useState<Hit[] | null>(null);

  useEffect(() => {
    let cancelled = false;
    setHits(null);
    api.search(q).then(
      (h) => !cancelled && setHits(h),
      (e) => !cancelled && onError(e),
    );
    return () => {
      cancelled = true;
    };
  }, [q, onError]);

  if (hits === null) return <p className="muted">Searching…</p>;

  const viewable: ViewItem[] = hits
    .filter((h) => h.kind === 'file' && h.media !== null)
    .map((h) => ({ rootId: h.root_id, path: h.path, entry: h }));

  return (
    <section>
      <h2>
        {hits.length === 0 ? 'No results' : `${hits.length} result${hits.length === 1 ? '' : 's'}`} for “{q}”
      </h2>
      {hits.length === 0 && (
        <p className="muted">Search matches file and folder names. New files appear after the next index scan.</p>
      )}
      <ul className="entries">
        {hits.map((h) => {
          const where = `${h.root_name}${parentOf(h.path) ? ` / ${parentOf(h.path)}` : ''}`;
          const label = (
            <>
              <span className="icon" aria-hidden>
                {iconFor(h)}
              </span>
              {h.name}
            </>
          );
          return (
            <li key={`${h.root_id}:${h.path}`} className="entry">
              {h.kind === 'dir' ? (
                <button className="link name" onClick={() => onNavigate(h.root_id, h.path)}>
                  {label}
                </button>
              ) : h.media ? (
                <button
                  className="link name"
                  onClick={() => onView(viewable, viewable.findIndex((v) => v.entry === h))}
                >
                  {label}
                </button>
              ) : (
                <span className="name">{label}</span>
              )}
              <span className="meta muted">
                <button className="link" onClick={() => onNavigate(h.root_id, parentOf(h.path))}>
                  {where}
                </button>
                {h.kind === 'file' && ` · ${formatSize(h.size)}`} · {formatDate(h.modified)}
              </span>
              {h.kind === 'file' && (
                <a className="download" href={api.fileUrl(h.root_id, h.path)} download>
                  Download
                </a>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
