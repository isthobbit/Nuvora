# Nuvora: Design Document

**Status:** Draft v0.5 (Phases 1–4 implemented; Phase 5 in progress: Android app written, not yet tested on a phone)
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
| Sign-in | Passkeys (`webauthn`), Argon2id passwords (`argon2-cffi`), TOTP | Passkeys are the main sign-in |
| Web UI | React + TypeScript + Vite, built as static files | Served by FastAPI. No Node runtime on the laptop. |
| Mobile | Expo (React Native), Android | Same API with bearer sessions. Keystore, biometrics, encrypted offline files. |
| Remote access | Tailscale + `tailscale serve` | HTTPS with a real certificate. Funnel is never used. |
| Desktop | Tray app (`pystray` + Tkinter), runs as the signed-in user | Status, QR pairing, devices, shared folders, alert notifications, keep-awake |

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
| 6 | Stolen laptop | Low | High | BitLocker (checked by `nuvora doctor`). TOTP secrets protected with DPAPI. |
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
- **Passkeys (WebAuthn)** *(implemented: `api/auth.py`, `api/account.py`)* are the main sign-in.
  - Sign-in is usernameless: discoverable credentials, with **user verification required** both when registering and when signing in.
  - The RP ID is the request's host name, which the Host allow-list has already checked. Origins allowed: `https://<host>`, plus `http://localhost` for development. Passkeys never work on bare IP addresses.
  - Credentials are stored per RP ID. The user handle is 32 random bytes, not the user's id.
  - A sign counter that goes backwards is refused and audited as `passkey.clone_suspected`.
  - Challenges live in an in-memory store: single use, bound to a purpose and (for registration and re-auth) to the session, expiring after 5 minutes, with a bounded size.
- **TOTP** (RFC 6238) is the second factor for password sign-in.
  - Once it's on, the right password answers `totp_required`, and a code is then needed. A wrong password never reveals whether TOTP is on.
  - Codes are accepted one 30-second step either side of the current time, and a used step is burnt with a conditional `UPDATE`, so a code can't be replayed.
  - The secret is encrypted with **DPAPI** (bound to the Windows account, plus app-specific entropy). If it can't be decrypted, sign-in fails closed; `nuvora user totp-off` resets it.
- **Device pairing** *(implemented)*:
  - The laptop shows a QR code for `https://<public url>/#pair=<code>`. The code is 256 random bits; only its hash is stored. It works once (conditional `UPDATE`), expires after 10 minutes, and replaces any older unused code. Creating one requires a recent sign-in.
  - The code sits in the URL fragment, so it never appears in request lines, proxy logs or `Referer`. The web app removes it from history once it has read it.
  - Redeeming it creates a device and a session tied to that device. The phone is then offered "Add a passkey".
  - Failed redemptions are rate-limited per IP.
- **Devices** group passkeys and sessions. Removing a device deletes its passkeys and revokes its sessions immediately. Sessions also stop working if their device is revoked (checked on every request).
- **Re-authentication for sensitive actions** *(implemented: `deps.recent_session`)*: adding passkeys, pairing, removing devices or sessions, TOTP changes, password change, and the audit viewer all require a sign-in (or `POST /api/auth/reauth` with password+TOTP or a passkey) within the last 5 minutes. Otherwise the server answers `403 reauth_required` and the UI prompts.
- **Lockout:** after 5 failures, for both the IP and the username, lock out for 30 s, doubling each time up to 1 h.
- Generic error messages ("Invalid username or password").

### 5.3 Sessions
- **Web:** a random 256-bit token in a cookie. **Only its SHA-256 hash is stored**, so a leaked database cannot be used to hijack sessions.
  - `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`, `__Host-` prefix when served over HTTPS.
  - 30-minute idle timeout and 7-day absolute lifetime, both enforced on the server.
  - Revocable: logout, password change and `nuvora sessions revoke` all revoke sessions.
  - **CSRF:** every state-changing request must carry `X-CSRF-Token` (a per-session random value), plus an Origin check.
- **Android app** *(`server/nuvora/api/app.py`, `mobile/`)*: pairing returns a random device secret (the server stores only its hash). The phone keeps it in the Keystore behind a fingerprint and trades it at each unlock for a bearer session of at most 12 hours (30 idle minutes), held in memory only. A new unlock ends the previous session. Bearer and cookie sessions are not interchangeable, so a cookie token can't be used to skip the CSRF check.
- **Offline files:** AES-256-GCM in 1 MB records. The authenticated data binds each record to its file, position and total size. Files are fetched by range and encrypted in memory, so saving never writes plaintext. The key sits in the same Keystore item as the device secret. Viewing writes a temporary copy to the app's private cache, removed when the file is closed, the app locks or restarts.
- **Remote wipe:** on `device_revoked` or `device_unknown` the app deletes its keys, then its files. It needs the app to be opened, so it is best effort; the fingerprint-bound key is what protects a stolen phone. After 30 days without contact the app wipes too.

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

**OS-level containment** *(implemented: `deploy/windows/Install-NuvoraService.ps1`, `winacl.py`)*: the server runs as a dedicated local account (`NuvoraSvc`).
- The account has a random password nobody knows, is hidden from the sign-in screen, and is not an administrator. Through the LSA API it gets *Log on as a batch job* (Task Scheduler does not grant it automatically), and is denied local, Remote Desktop and network sign-in.
- Its NTFS permissions grant *read* on the shared folders and *modify* only on the upload inbox, so even a bug in the path checks cannot reach other files.
- The code lives in Program Files, so only administrators can change it. The database lives in `ProgramData\Nuvora`, with inheritance removed: only SYSTEM, Administrators, the service and the owner can open it.
- `nuvora root add` and `root remove` keep the permissions in sync. `nuvora service acl` re-applies them.
- Protected paths now cover **every** profile under `C:\Users`, not just the current account's, because under the service account "home" is the service profile.

### 5.5 Serving files
- `Content-Disposition: attachment` by default.
- `inline` only for an allow-list of media types: JPEG, PNG, GIF, WebP, AVIF, MP4, WebM, MOV, MP3, M4A, WAV, OGG. **HTML, SVG, PDF and everything else always download.**
- File responses carry `Content-Security-Policy: default-src 'none'; img-src 'self'; media-src 'self'; sandbox`.
- `X-Content-Type-Options: nosniff` everywhere. Content types come from our own allow-list, never from the file's contents.
- HTTP Range support (Starlette `FileResponse`) for seeking within videos.

### 5.6 Uploads *(implemented: `server/nuvora/uploads.py`, `api/uploads.py`)*
- Only into the uploader's own **inbox folder** (`<NUVORA_INBOX_DIR>/<username>`, by default `~\Nuvora Inbox`), the only place the server writes. The inbox folder gets the same "never somewhere sensitive" checks as shared folders, so it is refused inside `AppData`, Nuvora's data folder and similar locations.
- In the API the inbox is **virtual root `0`**, so browsing, viewing and thumbnails reuse the same code paths. Users only ever see their own inbox.
- `POST /api/uploads?filename=…`: the request body is the raw file, so there's no multipart parser to attack. It is streamed to `.nuvora-partial/<random>.part` with a hard size limit (checked against the declared `Content-Length` and again while streaming) and a free-disk-space reserve.
- **Filename rules:** only the base name is kept, NFC-normalised. Forbidden characters (incl. `:`, which blocks alternate data streams) become `_`. Trailing dots and spaces are removed. Reserved names and 8.3 short names become `upload.<ext>`. Leading dots are neutralised. Deny-listed names are refused.
- **Blocked types:** executables and auto-running formats (`.exe`, `.dll`, `.bat`, `.ps1`, `.js`, `.vbs`, `.hta`, `.lnk`, `.url`, `.msi`, `.iso`, `.vhd`, `.chm`…), so a stolen session can't plant something you might double-click later.
- **Atomic, no overwrite:** the name is reserved with `O_CREAT|O_EXCL`, then the temp file is moved into place. Collisions become `name (1).ext`, `name (2).ext`, and so on.
- Tagged with **Mark-of-the-Web** (`Zone.Identifier` stream, ZoneId=3) so SmartScreen and Office Protected View treat the file as coming from the internet.
- Windows Defender real-time protection scans files as they're written. In addition, each upload is **scanned on demand** with `MpCmdRun -Scan -ScanType 3 -File … -DisableRemediation` before it is moved into place.
  - A threat gives 422; the file is deleted and the refusal audited.
  - If the scanner fails or times out, the file is kept (real-time protection still applies) and the audit entry notes it. The output is parsed, because exit code 2 means both "threat" and "error".
- Never executed, never shown inline unless they match the media allow-list.

### 5.7 Thumbnails and media *(implemented: `server/nuvora/thumbs.py`)*
- Decoded in a **spawned worker process pool**. A crash or hang in a decoder can't take down the server: there's a 30 s timeout, and the pool is rebuilt if it breaks.
- Pillow's `DecompressionBombWarning` is escalated to an error, so oversized images are rejected outright.
- EXIF orientation is applied. Transparency is composited onto white. Output is always a freshly encoded JPEG.
- `pillow-heif` for iPhone HEIC/HEIF. Optional `ffmpeg` (auto-detected) for video posters, run with `-protocol_whitelist file` so crafted media can't make it fetch URLs.
- Two sizes: `thumb` (320 px) and `preview` (1440 px, progressive JPEG at quality 75). The viewer shows the cached `thumb` scaled up at once and paints the preview over it, and preloads the neighbouring photos' previews. The preview is what the viewer shows for photos, which saves phone data and makes HEIC viewable in every browser.
- Disk cache in `<data_dir>/thumbs`, keyed by path, mtime, size and dimensions. **Failures are cached** too, so a malicious file isn't decoded again on every request.
- Thumbnails send `Cache-Control: private, max-age=604800`. The client adds `&v=<mtime>` to the URL so a change to the file invalidates the cached copy.

### 5.7a Search index *(implemented: `server/nuvora/indexer.py`)*
- A background thread rescans every shared folder every `NUVORA_INDEX_INTERVAL_MINUTES` (default 15), and `nuvora index` rescans on demand.
- The scanner uses **the same visibility rules as browsing**: no links or junctions, no hidden, system or deny-listed entries. The index can never reveal something browsing wouldn't.
- SQLite FTS5 with the **trigram** tokenizer gives substring search. Queries are always wrapped as one quoted phrase, so user input can never become FTS syntax. Queries shorter than 3 characters fall back to an escaped `LIKE`.
- Results are filtered by the user's grants in SQL. A folder that is unavailable (e.g. an unplugged drive) keeps its old index rather than being wiped.

### 5.8 Web hardening
- `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`
- `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, a restrictive `Permissions-Policy`
- `Cache-Control: no-store` on every `/api` response
- HSTS when served over HTTPS
- No API docs or OpenAPI schema exposed

### 5.9 Audit log
- An append-only `audit_log` table. SQLite triggers block `UPDATE` and `DELETE`.
- Records logins (success, failure, lockout), logouts, denied path requests, downloads and views (one entry per playback, not one per Range chunk), admin actions, and uploads (accepted and refused).
- **Viewer** *(implemented: `GET /api/audit`)*: needs a recent sign-in. The owner sees everything; members see only entries about themselves. Results are paginated and can be filtered by action prefix.
- **Alerts** (`GET /api/alerts`) cover:
  - new devices, passkeys and pairing codes
  - TOTP changes and password changes
  - sign-in from an IP address the account hasn't used before
  - failed sign-ins for your username
  - lockouts (owner only)
  - suspected passkey clones

  Dismissing them stores a per-user high-water mark. *Limitation:* someone who is signed in as you can dismiss them too. The tray app also raises each new alert as a Windows notification on the laptop, which a remote session can't dismiss.

### 5.10 Supply chain and host
- Dependencies pinned with hashes: `server/requirements.txt` and `requirements-dev.txt` (compiled with `uv pip compile --generate-hashes`, installed with `pip --require-hashes`), and `web/package-lock.json` (installed with `npm ci`). Dependabot: `.github/dependabot.yml`.
- BitLocker on. Windows Update on. The data folder ACL restricted to the service account. **`nuvora doctor`** checks:
  - the bind address and secure cookies
  - the allowed hosts and public URL
  - Tailscale Funnel (must be off)
  - which users are password-only
  - whether it's running as an administrator
  - the service account's folder permissions
  - whether the data folder is readable by broad groups
  - BitLocker status
  - whether the Defender scan is available
- Every JSON endpoint refuses bodies over 64 KiB (and chunked bodies without a length). Uploads have their own streaming limit.

---

## 6. Data model (SQLite)

```
users        id, username (unique, case-insensitive), password_hash, role ('owner'|'member'),
             disabled, created_at
devices      id, user_id → users, name, created_at, last_seen_at, revoked_at
sessions     id, token_hash (unique), user_id → users, device_id → devices (nullable),
             csrf_token, created_at, last_seen_at, expires_at, ip, user_agent, revoked_at,
             reauth_at, auth_method ('password'|'password+totp'|'passkey'|'pairing')   (Phase 3)
roots        id, name (unique), path (resolved, unique), created_at
grants       (user_id, root_id) PK, access ('read'|'readwrite'), created_at
audit_log    id, ts, actor_user_id, ip, action, target, outcome, detail   — append-only
schema_version

files        id, root_id → roots (cascade), rel_path, name, ext, kind
             ('dir'|'image'|'video'|'audio'|'document'|'other'), size, mtime, seen
             UNIQUE (root_id, rel_path)                                    (Phase 2)
files_fts    FTS5 (trigram) over files.name, kept in sync by triggers        (Phase 2)

users        + totp_secret (DPAPI), totp_last_step, webauthn_id, alerts_seen_id   (Phase 3)
passkeys     id, user_id → users, device_id → devices, credential_id (unique), public_key,
             sign_count, rp_id, transports, backed_up, created_at, last_used_at   (Phase 3)
pairing_codes id, token_hash (unique), user_id → users, device_name, created_at,
             expires_at, used_at                                                  (Phase 3)
```

Later: `favorites` and `tags`.

---

## 7. API (v1)

All endpoints are under `/api`. JSON responses. A session cookie is required unless noted. Unsafe methods require `X-CSRF-Token`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Liveness check (no login) |
| POST | `/api/auth/login` | `{username, password, totp?}` → sets cookie, returns `{username, role, csrf_token, auth_method, reauth_expires_at}` (no login) |
| POST | `/api/auth/passkey/options`, `/api/auth/passkey/login` | Usernameless passkey sign-in (no login) |
| POST | `/api/auth/pair` | `{token, device_name}`: redeem a pairing code (no login) |
| POST | `/api/auth/reauth`, `/api/auth/reauth/passkey/options`, `/api/auth/reauth/passkey` | Confirm it's you before sensitive actions |
| POST | `/api/auth/logout` | Revokes the current session |
| GET | `/api/auth/me` | Current user + CSRF token |
| GET | `/api/roots` | Shared folders this user can access, plus their inbox (id `0`) |
| GET | `/api/roots/{id}/entries?path=&sort=name\|size\|modified&order=asc\|desc` | List a folder. Each entry carries `media`, `thumb` and `inline` flags. |
| GET | `/api/roots/{id}/file?path=&inline=0\|1` | Download or view a file (supports Range) |
| GET | `/api/roots/{id}/thumb?path=&size=thumb\|preview` | JPEG thumbnail or preview |
| POST | `/api/uploads?filename=` | Raw-body upload into your own inbox → `{name, size}` |
| GET | `/api/search?q=&kind=` | Search file and folder names across your granted folders |
| GET | `/api/recent?kind=&limit=` | Most recently modified files |
| GET | `/api/dashboard` | Per-folder file counts and sizes, disk usage, recent media and files, index time |
| GET | `/api/account/security` | TOTP status, devices, active sessions |
| POST | `/api/account/passkeys/options`, `/api/account/passkeys` | Register a passkey (recent sign-in) |
| DELETE | `/api/account/devices/{id}`, `/api/account/sessions/{id}` | Remove a device / sign out a session (recent sign-in) |
| POST | `/api/account/pairing` | Pairing code → `{url, qr, expires_at, reachable}` (recent sign-in) |
| POST/DELETE | `/api/account/totp/setup`, `/totp/enable`, `/totp` | Authenticator-app codes (recent sign-in) |
| POST | `/api/account/password` | `{current, new}`: change password, sign out other sessions (recent sign-in) |
| GET | `/api/audit?before=&limit=&action=` | Audit log (recent sign-in; members see only their own) |
| GET/POST | `/api/alerts`, `/api/alerts/ack` | Security alerts since last dismissed |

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
| **1. Foundation** ✅ | Backend skeleton, schema, path checks, password login, sessions, browse, download, Range, web UI, CLI admin | Browse and download over `localhost` and over Tailscale. All tests pass. |
| **2. Files** ✅ | Thumbnails (incl. HEIC), gallery grid, full-screen viewer (photo/video/audio, swipe), search index (FTS5 trigram, periodic scan), recent files, uploads to inbox with progress, dashboard storage overview | Usable as a daily photo/file browser from the phone |
| **3. Hardening** ✅ | Passkeys, device pairing via QR, low-privilege service account + NTFS ACLs, DPAPI secrets, audit viewer + alerts, re-authentication for sensitive actions, lockfiles, running as a Windows service | Security checklist (§5) fully implemented |
| **4. Desktop** ✅ | Tray app: status, QR pairing, device list, folder management, keep-awake while plugged in | Non-technical setup without the CLI |
| **5. Mobile** (in progress) | Android app: fingerprint unlock, browse, view, download, encrypted offline files with remote wipe | Tested on an Android phone |
| **Later** | Camera roll backup, share to Nuvora, native iPhone app, favorites, tags, video transcoding for HEVC, installer for other users | — |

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
| Uploads go to a per-user inbox only (not into `readwrite` roots) | One writable location per user keeps the "read-mostly" principle. `readwrite` grants are reserved for a later, opt-in feature. |
| Inbox is virtual root `0` | Browsing, viewing and thumbnails reuse the hardened root code paths instead of duplicating them |
| Raw-body uploads, not multipart | No multipart parser dependency. True streaming with an exact size limit. Works the same from the browser and the future mobile app. |
| Periodic full rescan instead of a filesystem watcher | No extra dependency. Deterministic. Copes with network and removable drives. A watcher (`watchdog`) can be added later for faster updates. |
| Thumbnails in a spawned process pool | Isolates image decoders (a frequent source of vulnerabilities) from the server process |
| Viewer shows the 1440 px preview for photos | Less mobile data. Makes HEIC viewable in every browser. GIFs still use the original so they stay animated. |
| Videos that the browser can't play fall back to download | Covers HEVC `.mov` on non-Safari browsers. On-demand transcoding stays a "Later" item. |
| Background service = scheduled task at boot under a dedicated local account, not a Windows service | Python can't act as a Windows service without pywin32 or a wrapper exe. A task needs no extra dependency, starts before sign-in, restarts on failure, and still gives a separate low-privilege account. |
| Code installed into Program Files from the hash-pinned lockfile | Malware running as the user can't modify what the service runs. Supply-chain integrity is checked at install time. |
| Passkey RP ID taken from the (allow-listed) Host header | Works on `localhost` and the `.ts.net` name without configuration. Credentials are stored per RP ID. |
| Pairing code in the URL fragment | Never sent to the server in a request line, so never logged by proxies |
| Re-authentication window of 5 minutes, opened by any fresh sign-in | Stops someone who picks up an unlocked phone from adding their own passkey or reading the audit log, without nagging right after sign-in |
| DPAPI (current user + entropy) for TOTP secrets, fail closed | A copied database is useless elsewhere. Moving to another account means re-enrolling TOTP, a deliberate trade-off. |
| Tray app runs as the signed-in user and works on the database directly, not through the HTTP API | The owner already has Modify on the data folder and owns the shared folders (so can grant the service read access), so no elevation, no extra listening port and no API credentials are needed. Malware running as the user is out of scope (§4) and could do the same with the CLI. |
| Tray UI in Tkinter + `pystray` | Ships with Python, so only `pystray` (and `six`) is added to the lockfile. No web view, no local web server. |
| Closing the pairing window deletes an unused code | A QR code left on screen stops working as soon as the window closes, not only after 10 minutes. |
| Keep-awake uses `SetThreadExecutionState`, only on AC power, off by default | Changes nothing in the Windows power plan. Ends when the tray quits. |
| Android only; iPhone uses the web app | Installing a custom iPhone app needs Apple's paid program or a Mac, against the no-subscription goal |
| Long-lived device secret instead of a rotating refresh token | On Android every write to fingerprint-locked storage prompts again, so rotating would mean two prompts per unlock. A lost response could also lock the phone out and trigger a wipe. |
| Only two exact server answers trigger a wipe | A proxy error, rate limit or outage must never delete files |
| Uploads: extra Defender scan, fail open on scanner errors | Real-time protection still applies. Failing closed would break uploads on machines with third-party antivirus. |

## 11. Open questions
- ~~Windows service vs. a tray app that starts the server at login?~~ Decided: a boot-time task under the service account. The tray app (Phase 4) will only monitor and manage it.
- ~~Raise alerts outside the web UI, so they can't be dismissed by a stolen session.~~ Done: tray notifications.
- Should the indexer also cover upload inboxes so uploads are searchable?
- A size cap and eviction policy for the thumbnail cache.
