import { useCallback, useEffect, useRef, useState } from 'react';
import { api, type Entry } from '../api';

export type ViewItem = { rootId: number; path: string; entry: Entry };

type Props = { items: ViewItem[]; start: number; onClose: () => void };

/** Full-screen photo / video / audio viewer with keyboard and swipe navigation. */
export function Viewer({ items, start, onClose }: Props) {
  const [index, setIndex] = useState(start);
  const [failed, setFailed] = useState(false);
  const touchX = useRef<number | null>(null);
  const item = items[index];

  const prev = useCallback(() => setIndex((i) => Math.max(0, i - 1)), []);
  const next = useCallback(() => setIndex((i) => Math.min(items.length - 1, i + 1)), [items.length]);

  useEffect(() => setFailed(false), [index]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
      else if (e.key === 'ArrowLeft') prev();
      else if (e.key === 'ArrowRight') next();
    };
    window.addEventListener('keydown', onKey);
    document.body.classList.add('no-scroll');
    return () => {
      window.removeEventListener('keydown', onKey);
      document.body.classList.remove('no-scroll');
    };
  }, [onClose, prev, next]);

  if (!item) return null;
  const { rootId, path, entry } = item;
  const original = api.fileUrl(rootId, path, true);
  const preview = api.thumbUrl(rootId, path, entry.modified, 'preview');
  const isGif = entry.name.toLowerCase().endsWith('.gif');

  let content;
  if (failed || (!entry.inline && !entry.thumb)) {
    content = (
      <div className="viewer-fallback">
        <p>This file can't be shown in the browser.</p>
        <a className="button" href={api.fileUrl(rootId, path)} download>
          Download {entry.name}
        </a>
      </div>
    );
  } else if (entry.media === 'image') {
    // Downscaled preview saves phone data and handles HEIC; GIFs keep their animation.
    const src = isGif || !entry.thumb ? original : preview;
    content = <img className="viewer-media" src={src} alt={entry.name} onError={() => setFailed(true)} />;
  } else if (entry.media === 'video' && entry.inline) {
    content = (
      <video
        key={path}
        className="viewer-media"
        src={original}
        poster={entry.thumb ? preview : undefined}
        controls
        autoPlay
        playsInline
        onError={() => setFailed(true)}
      />
    );
  } else if (entry.media === 'audio' && entry.inline) {
    content = <audio key={path} src={original} controls autoPlay onError={() => setFailed(true)} />;
  } else {
    content = <img className="viewer-media" src={preview} alt={entry.name} onError={() => setFailed(true)} />;
  }

  return (
    <div
      className="viewer"
      role="dialog"
      aria-modal="true"
      aria-label={entry.name}
      onTouchStart={(e) => (touchX.current = e.touches[0].clientX)}
      onTouchEnd={(e) => {
        if (touchX.current === null) return;
        const dx = e.changedTouches[0].clientX - touchX.current;
        touchX.current = null;
        if (dx > 60) prev();
        else if (dx < -60) next();
      }}
    >
      <div className="viewer-bar">
        <span className="viewer-title">{entry.name}</span>
        <span className="muted">
          {index + 1} / {items.length}
        </span>
        <a className="button secondary" href={api.fileUrl(rootId, path)} download>
          Download
        </a>
        <button className="secondary" onClick={onClose} aria-label="Close">
          ✕
        </button>
      </div>
      <div className="viewer-stage">
        {index > 0 && (
          <button className="viewer-nav left" onClick={prev} aria-label="Previous">
            ‹
          </button>
        )}
        {content}
        {index < items.length - 1 && (
          <button className="viewer-nav right" onClick={next} aria-label="Next">
            ›
          </button>
        )}
      </div>
    </div>
  );
}
