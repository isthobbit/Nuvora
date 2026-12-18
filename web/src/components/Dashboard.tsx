import { useEffect, useState } from 'react';
import { api, INBOX_ROOT_ID, type Dashboard as DashboardData, type Hit } from '../api';
import { formatAgo, formatDate, formatSize, iconFor } from '../format';
import { Thumb } from './Thumb';
import type { ViewItem } from './Viewer';

type Props = {
  onNavigate: (rootId: number, path?: string) => void;
  onView: (items: ViewItem[], index: number) => void;
  onError: (err: unknown) => void;
};

const toItem = (h: Hit): ViewItem => ({ rootId: h.root_id, path: h.path, entry: h });

function parentOf(path: string): string {
  return path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '';
}

export function Dashboard({ onNavigate, onView, onError }: Props) {
  const [data, setData] = useState<DashboardData | null>(null);

  useEffect(() => {
    api.dashboard().then(setData, onError);
  }, [onError]);

  if (data === null) return <p className="muted">Loading…</p>;

  const media = data.recent_media.map(toItem);

  return (
    <div className="dashboard">
      <section>
        <div className="section-head">
          <h2>Shared folders</h2>
          <span className="muted small">
            {data.indexed_at ? `Index updated ${formatAgo(data.indexed_at)}` : 'Indexing…'}
          </span>
        </div>
        {data.roots.length === 0 ? (
          <p className="muted">
            Nothing is shared yet. On the laptop, run <code>nuvora root add</code> and{' '}
            <code>nuvora grant</code>.
          </p>
        ) : (
          <div className="grid">
            {data.roots.map((r) => {
              const used = r.disk_total && r.disk_free !== null ? r.disk_total - r.disk_free : null;
              return (
                <button key={r.id} className="card root-card" onClick={() => onNavigate(r.id)}>
                  <span className="root-name">📁 {r.name}</span>
                  <span className="muted small">
                    {r.files.toLocaleString()} files · {formatSize(r.bytes)}
                  </span>
                  <span className="muted small">
                    {r.images.toLocaleString()} photos · {r.videos.toLocaleString()} videos
                  </span>
                  {used !== null && r.disk_total ? (
                    <>
                      <span className="meter" aria-hidden>
                        <span style={{ width: `${(used / r.disk_total) * 100}%` }} />
                      </span>
                      <span className="muted small">
                        {formatSize(r.disk_free)} free of {formatSize(r.disk_total)}
                      </span>
                    </>
                  ) : (
                    <span className="error small">Folder unavailable</span>
                  )}
                </button>
              );
            })}
            <button className="card root-card" onClick={() => onNavigate(INBOX_ROOT_ID)}>
              <span className="root-name">📥 Uploads</span>
              <span className="muted small">Send photos and files to the laptop</span>
            </button>
          </div>
        )}
      </section>

      {media.length > 0 && (
        <section>
          <h2>Recent photos &amp; videos</h2>
          <div className="tiles">
            {media.map((item, i) => (
              <button
                key={`${item.rootId}:${item.path}`}
                className="tile"
                onClick={() => onView(media, i)}
                title={item.entry.name}
              >
                <Thumb rootId={item.rootId} path={item.path} entry={item.entry} />
                {item.entry.media === 'video' && <span className="tile-badge">▶</span>}
              </button>
            ))}
          </div>
        </section>
      )}

      {data.recent_files.length > 0 && (
        <section>
          <h2>Recently changed files</h2>
          <ul className="entries">
            {data.recent_files.map((h) => (
              <li key={`${h.root_id}:${h.path}`} className="entry">
                <span className="name">
                  <span className="icon" aria-hidden>
                    {iconFor(h)}
                  </span>
                  {h.name}
                </span>
                <span className="meta muted">
                  <button className="link" onClick={() => onNavigate(h.root_id, parentOf(h.path))}>
                    {h.root_name}
                    {parentOf(h.path) && ` / ${parentOf(h.path)}`}
                  </button>{' '}
                  · {formatDate(h.modified)}
                </span>
                <a className="download" href={api.fileUrl(h.root_id, h.path)} download>
                  Download
                </a>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
