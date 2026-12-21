"""SQLite connection handling and schema migrations."""

from __future__ import annotations

import sqlite3
from pathlib import Path

# Append new migrations; never edit one that has shipped.
MIGRATIONS: list[str] = [
    """
    CREATE TABLE users (
        id            INTEGER PRIMARY KEY,
        username      TEXT    NOT NULL UNIQUE COLLATE NOCASE,
        password_hash TEXT    NOT NULL,
        role          TEXT    NOT NULL CHECK (role IN ('owner', 'member')),
        disabled      INTEGER NOT NULL DEFAULT 0,
        created_at    INTEGER NOT NULL
    );

    CREATE TABLE devices (
        id           INTEGER PRIMARY KEY,
        user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name         TEXT    NOT NULL,
        created_at   INTEGER NOT NULL,
        last_seen_at INTEGER,
        revoked_at   INTEGER
    );

    CREATE TABLE sessions (
        id           INTEGER PRIMARY KEY,
        token_hash   TEXT    NOT NULL UNIQUE,
        user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        device_id    INTEGER REFERENCES devices(id) ON DELETE CASCADE,
        csrf_token   TEXT    NOT NULL,
        created_at   INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        expires_at   INTEGER NOT NULL,
        ip           TEXT,
        user_agent   TEXT,
        revoked_at   INTEGER
    );
    CREATE INDEX sessions_user ON sessions(user_id);

    CREATE TABLE roots (
        id         INTEGER PRIMARY KEY,
        name       TEXT    NOT NULL UNIQUE COLLATE NOCASE,
        path       TEXT    NOT NULL UNIQUE,
        created_at INTEGER NOT NULL
    );

    CREATE TABLE grants (
        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        root_id    INTEGER NOT NULL REFERENCES roots(id) ON DELETE CASCADE,
        access     TEXT    NOT NULL CHECK (access IN ('read', 'readwrite')),
        created_at INTEGER NOT NULL,
        PRIMARY KEY (user_id, root_id)
    );

    CREATE TABLE audit_log (
        id            INTEGER PRIMARY KEY,
        ts            REAL    NOT NULL,
        actor_user_id INTEGER,
        ip            TEXT,
        action        TEXT    NOT NULL,
        target        TEXT,
        outcome       TEXT    NOT NULL,
        detail        TEXT
    );
    CREATE INDEX audit_log_ts ON audit_log(ts);

    CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
    CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
    """,
    # 2: file index for search, recent files and storage stats.
    """
    CREATE TABLE files (
        id       INTEGER PRIMARY KEY,
        root_id  INTEGER NOT NULL REFERENCES roots(id) ON DELETE CASCADE,
        rel_path TEXT    NOT NULL,
        name     TEXT    NOT NULL,
        ext      TEXT    NOT NULL,
        kind     TEXT    NOT NULL,
        size     INTEGER,
        mtime    REAL    NOT NULL,
        seen     INTEGER NOT NULL,
        UNIQUE (root_id, rel_path)
    );
    CREATE INDEX files_recent ON files(mtime DESC);
    CREATE INDEX files_root_kind ON files(root_id, kind);

    -- Trigram tokenizer: substring search ("IMG_20" matches "IMG_20240101.jpg").
    CREATE VIRTUAL TABLE files_fts USING fts5(
        name, content='files', content_rowid='id', tokenize='trigram'
    );
    CREATE TRIGGER files_ai AFTER INSERT ON files BEGIN
        INSERT INTO files_fts(rowid, name) VALUES (new.id, new.name);
    END;
    CREATE TRIGGER files_ad AFTER DELETE ON files BEGIN
        INSERT INTO files_fts(files_fts, rowid, name) VALUES ('delete', old.id, old.name);
    END;
    -- Rescans only update size/mtime/seen, so this rarely fires.
    CREATE TRIGGER files_au AFTER UPDATE OF name ON files BEGIN
        INSERT INTO files_fts(files_fts, rowid, name) VALUES ('delete', old.id, old.name);
        INSERT INTO files_fts(rowid, name) VALUES (new.id, new.name);
    END;
    """,
    # 3: passkeys, device pairing, TOTP, re-authentication and alerts.
    """
    ALTER TABLE users ADD COLUMN totp_secret TEXT;            -- DPAPI-protected
    ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE users ADD COLUMN webauthn_id BLOB;            -- random user handle
    ALTER TABLE users ADD COLUMN alerts_seen_id INTEGER NOT NULL DEFAULT 0;

    ALTER TABLE sessions ADD COLUMN reauth_at INTEGER;
    ALTER TABLE sessions ADD COLUMN auth_method TEXT;

    CREATE TABLE passkeys (
        id            INTEGER PRIMARY KEY,
        user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        device_id     INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        credential_id BLOB    NOT NULL UNIQUE,
        public_key    BLOB    NOT NULL,
        sign_count    INTEGER NOT NULL,
        rp_id         TEXT    NOT NULL,
        transports    TEXT,
        backed_up     INTEGER NOT NULL DEFAULT 0,
        created_at    INTEGER NOT NULL,
        last_used_at  INTEGER
    );
    CREATE INDEX passkeys_user ON passkeys(user_id);
    CREATE INDEX devices_user ON devices(user_id);

    CREATE TABLE pairing_codes (
        id          INTEGER PRIMARY KEY,
        token_hash  TEXT    NOT NULL UNIQUE,
        user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        device_name TEXT    NOT NULL,
        created_at  INTEGER NOT NULL,
        expires_at  INTEGER NOT NULL,
        used_at     INTEGER
    );

    CREATE INDEX audit_log_actor ON audit_log(actor_user_id, id);
    """,
    # 4: the Android app. A paired app holds a random device secret (in the phone's
    # Keystore, behind biometrics) and trades it for short-lived bearer sessions.
    """
    CREATE TABLE app_devices (
        device_id      INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
        secret_hash    TEXT    NOT NULL UNIQUE,
        created_at     INTEGER NOT NULL,
        last_unlock_at INTEGER
    );
    """,
]


def connect(path: Path) -> sqlite3.Connection:
    # check_same_thread=False: FastAPI may run a request's dependencies and handler
    # on different threadpool threads; each connection is still used by one request.
    conn = sqlite3.connect(path, timeout=10, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 10000")
    return conn


def migrate(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")
    row = conn.execute("SELECT version FROM schema_version").fetchone()
    current = row[0] if row else 0
    for version, sql in enumerate(MIGRATIONS[current:], start=current + 1):
        conn.executescript(
            f"BEGIN;\n{sql}\n;DELETE FROM schema_version;"
            f"INSERT INTO schema_version VALUES ({version});\nCOMMIT;"
        )


def init_db(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = connect(path)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        migrate(conn)
    finally:
        conn.close()
