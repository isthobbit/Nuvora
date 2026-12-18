"""Background file indexer for search, recent files and storage stats.

Walks each shared folder with exactly the same visibility rules as the API
(no links/junctions, no hidden/system/deny-listed entries), so the index can
never reveal something browsing would not.
"""

from __future__ import annotations

import logging
import os
import stat
import threading
import time
from pathlib import Path

from nuvora import db
from nuvora.media import kind_for
from nuvora.paths import AccessPolicy, entry_visible, full_lstat

log = logging.getLogger("nuvora.indexer")

MAX_DEPTH = 64
BATCH = 500

_UPSERT = """
INSERT INTO files (root_id, rel_path, name, ext, kind, size, mtime, seen)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (root_id, rel_path) DO UPDATE SET
    kind = excluded.kind, ext = excluded.ext, size = excluded.size,
    mtime = excluded.mtime, seen = excluded.seen
"""


class Indexer:
    def __init__(self, db_path: Path, policy: AccessPolicy, interval_minutes: int) -> None:
        self.db_path = db_path
        self.policy = policy
        self.interval = interval_minutes * 60
        self.last_scan_at: float | None = None
        self._stop = threading.Event()
        self._scan_lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self.interval <= 0 or self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="nuvora-indexer", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.scan_all()
            except Exception:  # keep the thread alive; next run may succeed
                log.exception("index scan failed")
            self._stop.wait(self.interval)

    def scan_all(self) -> int:
        """Rescan every shared folder. Returns the number of entries indexed."""
        with self._scan_lock:
            conn = db.connect(self.db_path)
            try:
                total = 0
                for root in conn.execute("SELECT id, path FROM roots").fetchall():
                    if self._stop.is_set():
                        break
                    total += self._scan_root(conn, root["id"], Path(root["path"]))
                self.last_scan_at = time.time()
                return total
            finally:
                conn.close()

    def _scan_root(self, conn, root_id: int, root: Path) -> int:
        if not root.is_dir():
            log.warning("shared folder %s unavailable; keeping its old index", root)
            return 0
        seen = time.time_ns()
        count = 0
        batch: list[tuple] = []
        stack: list[tuple[Path, str, int]] = [(root, "", 0)]
        while stack:
            if self._stop.is_set():
                return count  # leave old rows in place; don't prune a partial scan
            directory, rel, depth = stack.pop()
            try:
                entries = list(os.scandir(directory))
            except OSError:
                continue
            for de in entries:
                try:
                    st = full_lstat(de.path, de.stat(follow_symlinks=False))
                except OSError:
                    continue
                if not entry_visible(de.name, st, self.policy):
                    continue
                child_rel = f"{rel}/{de.name}" if rel else de.name
                if stat.S_ISDIR(st.st_mode):
                    if depth < MAX_DEPTH:
                        stack.append((Path(de.path), child_rel, depth + 1))
                    row = (root_id, child_rel, de.name, "", "dir", None, st.st_mtime, seen)
                elif stat.S_ISREG(st.st_mode):
                    ext = os.path.splitext(de.name)[1].lower()
                    row = (root_id, child_rel, de.name, ext, kind_for(ext), st.st_size,
                           st.st_mtime, seen)
                else:
                    continue
                batch.append(row)
                count += 1
                if len(batch) >= BATCH:
                    conn.executemany(_UPSERT, batch)
                    conn.commit()
                    batch.clear()
        if batch:
            conn.executemany(_UPSERT, batch)
        conn.execute("DELETE FROM files WHERE root_id = ? AND seen <> ?", (root_id, seen))
        conn.commit()
        return count
