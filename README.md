# Nuvora

Private access to your Windows laptop's files from your phone or any browser, at home or away. No subscription and no cloud copy of your files.

> **Status:** Phase 2 complete. Features: dashboard with storage overview, photo gallery with thumbnails (incl. iPhone HEIC), full-screen photo/video viewer, search, recent files, downloads, and uploads from your phone to the laptop.
> See [docs/DESIGN.md](docs/DESIGN.md) for the architecture, threat model and roadmap.

## Layout

```
server/   FastAPI backend, CLI and tests (Python 3.11+)
web/      React + TypeScript web UI (Vite), built to web/dist and served by the backend
docs/     Design document
```

## Quick start (Windows, PowerShell)

### 1. Backend

```powershell
cd server
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

nuvora init
nuvora user add yourname --role owner
nuvora root add Pictures "C:\Users\<you>\Pictures"
nuvora grant yourname Pictures
```

Nuvora refuses to share dangerous folders: whole drives, your entire user profile, `AppData`, `Windows`, `Program Files`, and so on.

Uploads from your phone go to `C:\Users\<you>\Nuvora Inbox\<username>` (change it with `NUVORA_INBOX_DIR`). New files show up in search after the next index scan, every 15 minutes. Run `nuvora index` to scan right away.

**Optional:** install [ffmpeg](https://ffmpeg.org/) (e.g. `winget install Gyan.FFmpeg`) to get thumbnails for videos too.

### 2. Web UI

```powershell
cd web
npm install
npm run build        # outputs web/dist, which the backend serves at /
```

### 3. Run locally

```powershell
cd server
$env:NUVORA_COOKIE_SECURE = "false"   # plain http on localhost only; see below
nuvora serve
```

Open <http://127.0.0.1:8000>.

**For UI development** with hot reload, run `npm run dev` in `web/` and open <http://127.0.0.1:5173>. API calls are proxied to the backend.

## Access from your phone (Tailscale)

Nuvora never listens on your Wi-Fi or the public internet. Your phone reaches it through Tailscale, which works the same at home and away.

1. Install Tailscale on the laptop and your phone, and sign in to both with the same account. **Turn on MFA for that account.**
2. In the Tailscale admin console, give the laptop a nondescript name, and enable **MagicDNS** and **HTTPS certificates**.
3. On the laptop, put Tailscale's HTTPS proxy in front of Nuvora (this is `serve`, **not** `funnel`):
   ```powershell
   tailscale serve --bg --https=443 http://127.0.0.1:8000
   ```
4. Tell Nuvora its HTTPS host name, and switch secure cookies back on:
   ```powershell
   $env:NUVORA_ALLOWED_HOSTS = '["127.0.0.1","localhost","<laptop>.<tailnet>.ts.net"]'
   Remove-Item Env:NUVORA_COOKIE_SECURE   # default is true
   nuvora serve
   ```
5. On your phone, open `https://<laptop>.<tailnet>.ts.net`.

Optionally, restrict access with [Tailscale ACLs](https://tailscale.com/kb/1018/acls) so only your phone can reach the laptop on port 443.

## Configuration

Settings come from `NUVORA_*` environment variables, or from a `.env` file in the directory where you run `nuvora`.

| Variable | Default | Purpose |
|---|---|---|
| `NUVORA_DATA_DIR` | `%LOCALAPPDATA%\Nuvora` | Database location |
| `NUVORA_HOST` / `NUVORA_PORT` | `127.0.0.1` / `8000` | Bind address. Only loopback or Tailscale IPs are accepted. |
| `NUVORA_ALLOWED_HOSTS` | `["127.0.0.1","localhost"]` | Host header allow-list (JSON) |
| `NUVORA_COOKIE_SECURE` | `true` | Set `false` only for http on localhost |
| `NUVORA_SESSION_IDLE_MINUTES` | `30` | Idle sign-out |
| `NUVORA_SESSION_ABSOLUTE_HOURS` | `168` | Maximum session lifetime |
| `NUVORA_DENIED_NAMES` | see `config.py` | File-name patterns that are always hidden |
| `NUVORA_INBOX_DIR` | `~\Nuvora Inbox` | Where uploads go (one sub-folder per user) |
| `NUVORA_UPLOADS_ENABLED` | `true` | Turn uploads off entirely |
| `NUVORA_MAX_UPLOAD_MB` | `4096` | Per-file upload limit |
| `NUVORA_UPLOAD_MIN_FREE_MB` | `1024` | Refuse uploads that would leave less free disk space than this |
| `NUVORA_INDEX_INTERVAL_MINUTES` | `15` | How often to rescan for search (`0` = only via `nuvora index`) |
| `NUVORA_THUMBNAIL_WORKERS` | `2` | Parallel thumbnail processes |
| `NUVORA_FFMPEG_PATH` | auto-detect | ffmpeg for video thumbnails |

## CLI

```
nuvora init                              create the database
nuvora serve                             run the server
nuvora index                             rescan shared folders for search now
nuvora user add <name> [--role owner]    create a user
nuvora user passwd <name>                change a password (signs out everywhere)
nuvora root add <name> <path>            share a folder
nuvora root remove <name>                stop sharing a folder
nuvora root list                         list shared folders
nuvora grant <user> <root> [--access read|readwrite]
nuvora sessions revoke [user]            sign out all sessions
nuvora audit [-n 50]                     show the audit log
```

## Tests

```powershell
cd server
pytest
```

## Security checklist for your laptop

- [ ] BitLocker turned on
- [ ] MFA on the account you use for Tailscale
- [ ] `tailscale serve` used, never `tailscale funnel`
- [ ] Only the folders you need are shared
- [ ] Windows Update and Defender on
