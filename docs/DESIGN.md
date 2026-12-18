# Nuvora: Design Document

**Status:** Draft v0.1 (Phase 1 in progress)
**Last updated:** 2026-12-18

Nuvora lets you browse, view, download and upload the files on your own Windows laptop from your phone or browser, at home or away, with no subscription and no cloud copy of your data.

---

## 1. Goals and non-goals

### Goals
- Reach selected laptop folders from Android, iPhone and any browser.
- Photo gallery, video playback, file browsing, search, download and upload.
- Work the same way at home and away, without exposing anything to the public internet.
- **Strict security by default.** People who install it later will keep the defaults, so the defaults have to be safe.
- Ready for more than one person (see §8), but v1 ships for one person.

### Non-goals (for now)
- Syncing like Dropbox or OneDrive. Nuvora gives live access. Offline copies on the phone are an explicit, per-file choice.
- Hosting files for strangers or making public share links.
- Running on a server that isn't your own machine.

---

## 2. Principles

1. **Never on the public internet.** The server is reachable only from `localhost`, and from your own devices through Tailscale.
2. **Defense in depth.** Each layer assumes the one in front of it failed: network → login → session → path checks → OS permissions.
3. **Deny by default.** Only folders you explicitly add are visible. Inside them, sensitive files are still hidden.
4. **Read-mostly.** In v1, remote clients can read files and upload into an inbox folder, and nothing more. They can't delete, rename, move or overwrite anything.
5. **Admin actions happen at the laptop.** Adding folders, users and devices requires local access (CLI now, tray app later). It is never possible remotely.
6. **Few dependencies, all pinned.** Every library adds attack surface.
7. **Log what matters.** Logins, downloads, uploads and denied requests go into an append-only audit log.

---

## 3. Architecture

```
 ┌──────────────┐        ┌──────────────┐
 │ Phone (web / │        │   Browser    │
 │  Expo app)   │        │ (any device) │
 └──────┬───────┘        └──────┬───────┘
        │   Tailscale (WireGuard, your devices only)
        └───────────┬───────────┘
                    ▼
     ┌────────────────────────────────────┐
     │  Windows laptop                    │
     │                                    │
     │  tailscale serve  (HTTPS, *.ts.net │
     │        │           certificate)    │
     │        ▼                           │
     │  Nuvora server  127.0.0.1:8000     │
     │  ├─ FastAPI  /api/*                │
     │  ├─ Static web UI  /               │
     │  └─ SQLite  (users, sessions,      │
     │             grants, audit log)     │
     │        │                           │
     │        ▼  (read-only, via path     │
     │           checks + NTFS ACLs)      │
     │  Shared folders: Pictures, Videos… │
     └────────────────────────────────────┘
```

| Component | Technology | Notes |
|---|---|---|
| Backend | Python 3.11+, FastAPI, Uvicorn | Streams files and supports Range requests (video seeking) |
| Metadata | SQLite (WAL), plain-SQL migrations | One file in `%LOCALAPPDATA%\Nuvora` |
| Passwords | Argon2id (`argon2-cffi`) | Passkeys in Phase 3 |
| Web UI | React + TypeScript + Vite, built as static files | Served by FastAPI. No Node runtime on the laptop. |
| Mobile | Expo (React Native), Phase 5 | Same API. Keychain/Keystore, biometrics, background upload. |
| Remote access | Tailscale + `tailscale serve` | HTTPS with a real certificate. Funnel is never used. |
| Desktop | Tray app, Phase 4 | Status, device pairing QR codes, revoking devices |

**Recommended deployment:** the server binds to `127.0.0.1` only, and `tailscale serve` terminates HTTPS and forwards to it. The server refuses to bind to anything other than loopback or a Tailscale address unless explicitly overridden.

---

## 4. Threat model

### Assets
1. The contents of the shared folders (photos, documents)
2. **Everything else on the laptop** (must stay unreachable)
3. Login credentials and session tokens
4. Offline copies on phones (Phase 5)

### Adversaries and priorities

| # | Threat | Likelihood | Impact | Primary controls |
|---|---|---|---|---|
| 1 | Someone on the internet reaches the server | Low (with controls) | Critical | Never exposed publicly. Loopback/Tailscale-only binding. Tailscale ACLs. App login. |
| 2 | Lost or stolen phone | **High** | High | Each device revocable, short sessions, biometric unlock, encrypted offline files, new-device alerts |
| 3 | An app bug exposes files outside shared folders | Medium | Critical | Opaque root IDs, strict path checks, a canonical round-trip check, no following links, a low-privilege Windows user |
| 4 | A malicious file (uploaded, or already on disk) | Medium | High | No inline HTML/SVG, CSP, `nosniff`, sandboxed file responses, thumbnails in a separate process, Mark-of-the-Web on uploads |
| 5 | Tailscale / identity-provider account compromise | Low | High | MFA on the identity provider, Tailscale device approval, Tailnet Lock. App login is still required. |
| 6 | Stolen laptop | Low | High | BitLocker. Secrets protected with DPAPI (Phase 3). |
| 7 | Someone on the same Wi-Fi | Medium | Low (with controls) | Server not on the LAN interface. Tailscale encrypts traffic. |
| 8 | Brute-force login | Medium | Medium | Argon2id, lockout per IP and per user with exponential backoff, audit + alerting |
| 9 | CSRF / DNS rebinding | Low | Medium | `SameSite=Strict` cookies, CSRF token, Origin check, Host allow-list |

### Out of scope
Nation-state attackers, malware already running on the laptop as the user, physical hardware attacks, and time-of-check/time-of-use races by a local attacker who can already write to the shared folders.

---

## 5. Security controls

### 5.1 Network
- Bind to `127.0.0.1` (default) or a Tailscale address (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`). Any other address is refused at startup unless `NUVORA_ALLOW_UNSAFE_BIND=true`.
- Expose it to your tailnet with `tailscale serve --bg --https=443 http://127.0.0.1:8000`. **Never use Funnel.**
- Tailscale ACLs: only your own devices may reach the laptop on 443.
- **Host allow-list** (`TrustedHostMiddleware`) blocks DNS rebinding. Add your `*.ts.net` name to `NUVORA_ALLOWED_HOSTS`.
- Give the laptop a nondescript Tailscale machine name. HTTPS certificates appear in public Certificate Transparency logs.

### 5.2 Authentication
- **Phase 1:** username + password, hashed with Argon2id (minimum 12 characters). Unknown usernames are checked against a dummy hash so response timing doesn't reveal which usernames exist.
- **Phase 3:** passkeys (WebAuthn) as the main login. Password + TOTP kept as a fallback.
- **Phase 3:** each device is paired by scanning a QR code shown at the laptop. Every device has its own credential and can be revoked individually.
- **Lockout:** after 5 failures, for both the IP and the username, lock out for 30 s, doubling each time up to 1 h.
- Generic error messages ("Invalid username or password").

### 5.3 Sessions
- **Web:** a random 256-bit token in a cookie. **Only its SHA-256 hash is stored**, so a leaked database cannot be used to hijack sessions.
  - `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`, `__Host-` prefix when served over HTTPS.
  - 30-minute idle timeout and 7-day absolute lifetime, both enforced on the server.
  - Revocable: logout, password change and `nuvora sessions revoke` all revoke sessions.
  - **CSRF:** every state-changing request must carry `X-CSRF-Token` (a per-session random value), plus an Origin check.
- **Mobile (Phase 5):** short-lived access token plus a rotating refresh token, stored in the Keychain/Keystore and released only after biometric unlock.

### 5.4 File access (the most security-critical code)
Implemented in `server/nuvora/paths.py`, with dedicated tests.

1. Clients send **`root_id` + a relative POSIX path**, never absolute paths.
2. **Each path component is checked on its own.** These are rejected:
   - `..`, `.` and empty components
   - control characters and the characters `< > : " | ? * \`, which rules out alternate data streams and drive letters
   - names ending in a dot or a space
   - Windows device names (`CON`, `NUL`, `COM1`…, including forms with an extension such as `NUL.txt`)
   - 8.3 short-name patterns (`PROGRA~1`)
3. Each step of the walk is `lstat`ed without following links. **Symlinks, junctions and other name-surrogate reparse points are refused.** OneDrive cloud placeholders are *not* name surrogates and are allowed.
4. Hidden and system files, dotfiles and a configurable deny-list (`.ssh`, `.env`, `*.kdbx`, `*.pem`, `desktop.ini`…) are invisible and inaccessible.
5. The final path is resolved with `realpath(strict=True)` and must lie within the resolved root.
6. **Canonical round-trip check:** the resolved path, relative to the root, must equal the requested components (case-insensitively on Windows). This catches anything the OS normalizes differently from what was requested.
7. Rejected requests return **404** (no difference between "denied" and "missing"), and the reason goes to the audit log.

**Registering a shared folder** (`validate_root`) refuses:
- drive roots
- your user profile folder and anything above it
- anything that overlaps with `AppData`, `.ssh`, `Windows`, `Program Files`, `ProgramData` or Nuvora's own data folder
- folders that are themselves links or junctions

**OS-level containment (Phase 3):** run the server as a dedicated low-privilege local Windows account whose NTFS permissions grant *read* on the shared folders and *write* only on the upload inbox. Then even a bug in the path checks cannot reach other files.

### 5.5 Serving files
- `Content-Disposition: attachment` by default.
- `inline` only for an allow-list of media types: JPEG, PNG, GIF, WebP, AVIF, MP4, WebM, MOV, MP3, M4A, WAV, OGG. **HTML, SVG, PDF and everything else always download.**
- File responses carry `Content-Security-Policy: default-src 'none'; img-src 'self'; media-src 'self'; sandbox`.
- `X-Content-Type-Options: nosniff` everywhere. Content types come from our own allow-list, never from the file's contents.
- HTTP Range support (Starlette `FileResponse`) for seeking within videos.

### 5.6 Uploads (Phase 2)
- Only into a per-user **inbox folder**, the only folder the server can write to.
- Streamed to a temp file, with a size limit. The server chooses the final name, nothing is ever overwritten, and the name is checked with the same component rules.
- Tagged with **Mark-of-the-Web** (`Zone.Identifier` alternate data stream, ZoneId=3) so Windows treats them as coming from the internet.
- Optional Defender scan (`MpCmdRun.exe -Scan -ScanType 3 -File`).
- Never executed, never shown inline unless they match the media allow-list.

### 5.7 Thumbnails and media (Phase 2)
- Generated in a **separate process** with resource limits. Pillow's `MAX_IMAGE_PIXELS` stays enabled (protection against decompression bombs).
- `pillow-heif` for iPhone HEIC photos. `ffmpeg` for video posters. Both kept up to date.
- Cached in the data folder, keyed by file ID and mtime.

### 5.8 Web hardening
- `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`
- `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, a restrictive `Permissions-Policy`
- `Cache-Control: no-store` on every `/api` response
- HSTS when served over HTTPS
- No API docs or OpenAPI schema exposed

### 5.9 Audit log
- An append-only `audit_log` table. SQLite triggers block `UPDATE` and `DELETE`.
- Records logins (success, failure, lockout), logouts, listings of denied paths, downloads and views (one entry per playback, not one per Range chunk), admin actions, and uploads (Phase 2).
- Phase 3: viewable in the dashboard (requires logging in again), with alerts for new devices and repeated failures.

### 5.10 Supply chain and host
- Dependencies pinned with a lockfile (Phase 3: `uv lock` / `npm ci`). Dependabot alerts.
- BitLocker on. Windows Update on. The data folder ACL restricted to the service account.

---

## 6. Data model (SQLite)

```
users        id, username (unique, case-insensitive), password_hash, role ('owner'|'member'),
             disabled, created_at
devices      id, user_id → users, name, created_at, last_seen_at, revoked_at        (Phase 3)
sessions     id, token_hash (unique), user_id → users, device_id → devices (nullable),
             csrf_token, created_at, last_seen_at, expires_at, ip, user_agent, revoked_at
roots        id, name (unique), path (resolved, unique), created_at
grants       (user_id, root_id) PK, access ('read'|'readwrite'), created_at
audit_log    id, ts, actor_user_id, ip, action, target, outcome, detail   — append-only
schema_version
```

Phase 2 adds `files` (an index for search via FTS5, with stable opaque IDs), `favorites` and `tags`.

---

## 7. API (v1)

All endpoints are under `/api`. JSON responses. A session cookie is required unless noted. Unsafe methods require `X-CSRF-Token`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Liveness check (no login) |
| POST | `/api/auth/login` | `{username, password}` → sets cookie, returns `{username, role, csrf_token}` (no login) |
| POST | `/api/auth/logout` | Revokes the current session |
| GET | `/api/auth/me` | Current user + CSRF token |
| GET | `/api/roots` | Shared folders this user can access |
| GET | `/api/roots/{id}/entries?path=&sort=name\|size\|modified&order=asc\|desc` | List a folder |
| GET | `/api/roots/{id}/file?path=&inline=0\|1` | Download or view a file (supports Range) |

Coming next: `GET /api/search`, `GET /api/roots/{id}/thumb`, `POST /api/uploads`, `GET /api/recent`, device and passkey endpoints.

---

## 8. Multiple users

There are two separate ways other people might use Nuvora:

1. **Each person runs their own copy** on their own laptop. This is the expected case. They control their own data. What this requires: an easy installer, a setup wizard that refuses dangerous folders, and safe defaults that need no security knowledge.
2. **Several people use one laptop**, for example family members. The schema already supports it:
   - `role`: an `owner` manages the system, a `member` can only see folders they were granted
   - `grants`: access per user and per root (`read` / `readwrite`)
   - a separate upload inbox per user (Phase 2)
   - every audit entry records who acted

Every file endpoint checks the grant first. A user who asks for a root they have no grant for gets a 404.

---

## 9. Roadmap

| Phase | Scope | Exit criteria |
|---|---|---|
| **1. Foundation** *(now)* | Backend skeleton, schema, path checks, password login, sessions, browse, download, Range, web UI, CLI admin | Browse and download over `localhost` and over Tailscale. All tests pass. |
| **2. Files** | Thumbnails (incl. HEIC), gallery view, video player, search index (FTS5 + watcher), recent files, uploads to inbox, dashboard storage overview | Usable as a daily photo/file browser from the phone |
| **3. Hardening** | Passkeys, device pairing via QR, low-privilege service account + NTFS ACLs, DPAPI secrets, audit viewer + alerts, re-authentication for sensitive actions, lockfiles, running as a Windows service | Security checklist (§5) fully implemented |
| **4. Desktop** | Tray app: status, QR pairing, device list, folder management, keep-awake while plugged in | Non-technical setup without the CLI |
| **5. Mobile** | Expo app: biometric unlock, background upload from camera roll, encrypted offline files with remote wipe | Tested on Android and iPhone |
| **Later** | Favorites, tags, video transcoding for HEVC, installer for other users | — |

---

## 10. Decisions log

| Decision | Rationale |
|---|---|
| Static React build served by FastAPI instead of a Next.js server | One process on the laptop, smaller attack surface, nothing gained from SSR |
| Plain-SQL migrations instead of Alembic | A small schema doesn't justify another dependency. Easy to switch later. |
| Session cookies on the web, not JWTs in localStorage | Revocable, not readable by scripts (`HttpOnly`) |
| Tailscale for remote access, even at home | One address everywhere. Direct LAN path when you're home. No port forwarding. |
| Folder navigation stored in the URL query (`?root=&path=`) | No server-side SPA fallback route needed. Back/forward and bookmarks work. |
| 404 for denied paths | Doesn't reveal whether a file exists |

## 11. Open questions
- Should uploads go to one inbox, or should the user choose a destination inside a `readwrite` root?
- How to handle HEVC videos on browsers that can't play them: transcode on demand, or download only?
- Windows service vs. a tray app that starts the server at login?
