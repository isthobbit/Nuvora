import { useEffect, useState } from 'react';
import { api, INBOX_ROOT_ID, type Listing, type Order, type SortKey } from '../api';
import { formatDate, formatSize, iconFor, joinPath } from '../format';
import { Thumb } from './Thumb';
import { UploadPanel } from './UploadPanel';
import type { ViewItem } from './Viewer';

type Layout = 'list' | 'grid';
const LAYOUT_KEY = 'nuvora.layout'; // a UI preference only; nothing sensitive in storage

type Props = {
  rootId: number;
  path: string;
  onNavigate: (rootId: number | null, path?: string) => void;
  onView: (items: ViewItem[], index: number) => void;
  onError: (err: unknown) => void;
  onUnauthorized: () => void;
};

export function FolderView({ rootId, path, onNavigate, onView, onError, onUnauthorized }: Props) {
  const [listing, setListing] = useState<Listing | null>(null);
  const [sort, setSort] = useState<SortKey>('name');
  const [order, setOrder] = useState<Order>('asc');
  const [reload, setReload] = useState(0);
  const [layout, setLayout] = useState<Layout>(
    () => (localStorage.getItem(LAYOUT_KEY) as Layout | null) ?? 'grid',
  );

  useEffect(() => {
    let cancelled = false;
    api.entries(rootId, path, sort, order).then(
      (l) => !cancelled && setListing(l),
      (e) => !cancelled && onError(e),
    );
    return () => {
      cancelled = true;
    };
  }, [rootId, path, sort, order, reload, onError]);

  function changeLayout(next: Layout) {
    setLayout(next);
    localStorage.setItem(LAYOUT_KEY, next);
  }

  const crumbs = path ? path.split('/') : [];
  const viewable: ViewItem[] = (listing?.entries ?? [])
    .filter((e) => e.kind === 'file' && e.media !== null)
    .map((e) => ({ rootId, path: joinPath(listing!.path, e.name), entry: e }));

  function open(name: string) {
    const index = viewable.findIndex((v) => v.entry.name === name);
    if (index >= 0) onView(viewable, index);
  }

  return (
    <section>
      <nav className="crumbs" aria-label="Breadcrumb">
        <button className="link" onClick={() => onNavigate(null)}>
          Home
        </button>
        <span>/</span>
        <button className="link" onClick={() => onNavigate(rootId)}>
          {listing?.root_name ?? '…'}
        </button>
        {crumbs.map((c, i) => (
          <span key={i} className="crumb">
            <span>/</span>
            <button className="link" onClick={() => onNavigate(rootId, crumbs.slice(0, i + 1).join('/'))}>
              {c}
            </button>
          </span>
        ))}
      </nav>

      {rootId === INBOX_ROOT_ID && (
        <UploadPanel onUploaded={() => setReload((n) => n + 1)} onUnauthorized={onUnauthorized} />
      )}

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
        <span className="spacer" />
        <div className="segmented" role="group" aria-label="Layout">
          <button className={layout === 'grid' ? 'active' : ''} onClick={() => changeLayout('grid')}>
            Grid
          </button>
          <button className={layout === 'list' ? 'active' : ''} onClick={() => changeLayout('list')}>
            List
          </button>
        </div>
      </div>

      {listing === null ? (
        <p className="muted">Loading…</p>
      ) : listing.entries.length === 0 ? (
        <p className="muted">This folder is empty.</p>
      ) : layout === 'grid' ? (
        <div className="tiles">
          {listing.entries.map((e) => {
            const entryPath = joinPath(listing.path, e.name);
            const isDir = e.kind === 'dir';
            const content = (
              <>
                <Thumb rootId={rootId} path={entryPath} entry={e} />
                {e.media === 'video' && <span className="tile-badge">▶</span>}
                <span className="tile-label">{e.name}</span>
              </>
            );
            if (isDir)
              return (
                <button key={e.name} className="tile" onClick={() => onNavigate(rootId, entryPath)}>
                  {content}
                </button>
              );
            if (e.media)
              return (
                <button key={e.name} className="tile" onClick={() => open(e.name)} title={e.name}>
                  {content}
                </button>
              );
            return (
              <a key={e.name} className="tile" href={api.fileUrl(rootId, entryPath)} download title={e.name}>
                {content}
              </a>
            );
          })}
        </div>
      ) : (
        <ul className="entries">
          {listing.entries.map((e) => {
            const entryPath = joinPath(listing.path, e.name);
            return (
              <li key={e.name} className="entry">
                {e.kind === 'dir' ? (
                  <button className="link name" onClick={() => onNavigate(rootId, entryPath)}>
                    <span className="icon" aria-hidden>
                      📁
                    </span>
                    {e.name}
                  </button>
                ) : e.media ? (
                  <button className="link name" onClick={() => open(e.name)}>
                    <span className="icon" aria-hidden>
                      {iconFor(e)}
                    </span>
                    {e.name}
                  </button>
                ) : (
                  <span className="name">
                    <span className="icon" aria-hidden>
                      {iconFor(e)}
                    </span>
                    {e.name}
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
      {listing?.truncated && <p className="muted">Showing the first {listing.entries.length} items.</p>}
    </section>
  );
}
