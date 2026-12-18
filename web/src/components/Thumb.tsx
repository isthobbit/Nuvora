import { useState } from 'react';
import { api, type Entry } from '../api';
import { iconFor } from '../format';

type Props = { rootId: number; path: string; entry: Entry };

/** Lazy-loaded thumbnail that falls back to an icon. */
export function Thumb({ rootId, path, entry }: Props) {
  const [failed, setFailed] = useState(false);
  if (!entry.thumb || failed) {
    return (
      <span className="thumb-icon" aria-hidden>
        {iconFor(entry)}
      </span>
    );
  }
  return (
    <img
      className="thumb-img"
      src={api.thumbUrl(rootId, path, entry.modified)}
      alt=""
      loading="lazy"
      decoding="async"
      onError={() => setFailed(true)}
    />
  );
}
