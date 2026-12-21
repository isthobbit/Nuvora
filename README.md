# Nuvora

Private access to your Windows laptop's files from your phone or any browser, at home or away. No subscription and no cloud copy of your files.

> **Status:** Phase 4 complete. Features: dashboard with storage overview, photo gallery with thumbnails (incl. iPhone HEIC), full-screen photo/video viewer, search, recent files, downloads, and uploads from your phone to the laptop.
> Security: passkeys, phone pairing by QR code, authenticator-app codes, a device and session list, an activity log with alerts, a Defender scan of uploads, `nuvora doctor`, and an installer that runs Nuvora under its own low-privilege Windows account.
> Desktop: a tray icon to share folders, pair phones, manage devices and see alerts without the command line.
> See [docs/DESIGN.md](docs/DESIGN.md) for the architecture, threat model and roadmap.

## Layout

```
server/   FastAPI backend, CLI, tray app (nuvora/desktop) and tests (Python 3.11+)
mobile/   Android app (Expo / React Native)
web/      React + TypeScript web UI (Vite), built to web/dist and served by the backend
deploy/   Windows service installer (low-privilege account), updater, uninstaller
docs/     Design document
```

## Quick start (Windows, PowerShell)

### 1. Backend

```powershell
cd server
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install --require-hashes -r requirements-dev.txt   # exact, hash-checked versions
pip install --no-deps -e .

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
npm ci               # installs exactly what package-lock.json pins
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

Also set `NUVORA_PUBLIC_URL=https://<laptop>.<tailnet>.ts.net`, so pairing QR codes point at the address your phone can reach.

## Passkeys, pairing and two-factor sign-in

Open the menu (your name, top right), then **Security**:

- **Pair a phone:** shows a QR code. Scan it with the phone's camera to sign the phone in, then add a passkey on it. Each code works once and expires after 10 minutes. You can also make one from the laptop's terminal: `nuvora pair <user>`.
- **Add passkey here:** sign in with your fingerprint, face or PIN instead of a password. Passkeys are tied to the address you use, so a passkey made on `localhost` only works on `localhost`, and one made on your `.ts.net` address only works there. Passkeys don't work on an IP address such as `127.0.0.1`.
- **Authenticator app:** once it's on, signing in with your password also needs a 6-digit code.
- **Devices and sessions:** shows everything that's signed in. Removing a device deletes its passkeys and signs it out right away.

Before sensitive actions (adding a passkey, pairing, removing a device, turning codes off, changing your password, opening the activity log), Nuvora asks you to confirm it's you, unless you signed in within the last 5 minutes.

**Activity** (in the same menu) shows the audit log. The dashboard shows an alert when a device is paired, a passkey is added, someone signs in from a new address, or sign-in attempts fail.

**Lost your phone?** On the laptop, run `nuvora devices list <user>` and then `nuvora devices revoke <id>`. If it had your authenticator app, run `nuvora user totp-off <user>` too.

## Run as a service (recommended)

`deploy\windows\Install-NuvoraService.ps1` runs Nuvora in the background from boot, under its own Windows account (`NuvoraSvc`). That account is not an administrator and has a random password nobody knows. It can **read** only your shared folders and **write** only to the upload inbox, so even a bug in Nuvora can't reach the rest of your files.

You need Python installed for all users. The Microsoft Store version and per-user installs won't work, because the service account can't run them:

```powershell
winget install Python.Python.3.12 --scope machine
cd web; npm ci; npm run build; cd ..
# In an elevated PowerShell:
.\deploy\windows\Install-NuvoraService.ps1 -Python "C:\Program Files\Python312\python.exe" `
    -PublicUrl https://<laptop>.<tailnet>.ts.net -MigrateFrom "$env:LOCALAPPDATA\Nuvora"
```

The installer:
- puts the code in `C:\Program Files\Nuvora`, installed from the hash-pinned lockfile
- puts the database in `C:\ProgramData\Nuvora`, which only SYSTEM, administrators, the service and you can open
- writes the settings to `C:\ProgramData\Nuvora\nuvora.env`
- logs to `C:\ProgramData\Nuvora\logs\nuvora.log`
- sets `NUVORA_DATA_DIR` for the whole machine, so `nuvora` commands in new terminals manage the service

`nuvora root add` gives the service account read access to each new folder automatically. Folders that OneDrive keeps online-only can't be opened by another account, so set them to **Always keep on this device**.

## Tray icon

The installer adds **Nuvora** to the Start menu. It runs as you, by the clock:

- **Status:** whether the server answers, the phone address, whether Tailscale is connected, and a one-click security check (`nuvora doctor`)
- **Shared folders:** share a folder (read-only, with the service account's access set for you) or stop sharing it
- **Devices:** pair a phone with a QR code, see which devices have a passkey, remove a lost one
- **Activity:** recent security events, plus a Windows notification for each new one, so a stolen session can't hide them by dismissing the web banner
- **Keep awake while plugged in** (off by default): stops idle sleep only while on AC power. Closing the lid still follows your Windows setting.

The icon is green when all is well, amber when Tailscale is off, and red when the server isn't answering. It starts with Windows unless you untick that. It needs no administrator rights, except **Restart server**, which asks for them.

To update it after pulling changes (and `npm run build` if the web UI changed), run `.\deploy\windows\Update-Nuvora.ps1` in an elevated PowerShell. It stops the service and the tray icon first, since Windows can't replace files that are in use, and starts both again.

To remove it: `.\deploy\windows\Uninstall-NuvoraService.ps1` (add `-RemoveData` to delete the database too). Your files are never touched.

## Android app

Opens with your fingerprint, browses and plays your shared folders, and keeps chosen files on the phone, encrypted. The iPhone uses the web app. The app is built by Expo's free cloud service:

```powershell
cd mobile
npm ci
npx eas-cli@latest login       # free account at expo.dev
npx eas-cli@latest init        # once: links the project to your account
npm run build:apk              # prints a link and QR code to install on the phone
```

Then turn on Tailscale on the phone, open the app and scan the code from **Nuvora icon > Pair a phone**.

- **Removing the phone** on the laptop ends its access at once. The app deletes its offline files the next time it is opened with a connection. Without contact for `NUVORA_APP_OFFLINE_DAYS` (30), it deletes them when next opened.
- **Changing the phone's fingerprints** makes Android destroy the key. The app then deletes its offline files and has to be paired again.
- **Open with** and **Download** hand out a readable copy that Nuvora no longer controls.

Checks: `npm run typecheck` and `npm test`.

## Configuration

Settings come from `NUVORA_*` environment variables, a `.env` file in the directory where you run `nuvora`, or `<data dir>\nuvora.env`. That last file wins, and the service installer writes it.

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
| `NUVORA_PUBLIC_URL` | unset | Address phones use (`https://….ts.net`), put into pairing QR codes |
| `NUVORA_REAUTH_MINUTES` | `5` | How long a sign-in unlocks sensitive actions |
| `NUVORA_PAIRING_MINUTES` | `10` | Lifetime of a pairing code |
| `NUVORA_UPLOAD_AV_SCAN` | `true` | Scan each upload with Microsoft Defender before keeping it |
| `NUVORA_SERVICE_ACCOUNT` | unset | Account the service runs as (set by the installer) |
| `NUVORA_LOG_FILE` | unset | Write the server log to this file (no per-request access log) |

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
nuvora user totp-off <name>              turn off authenticator codes (lost phone)
nuvora sessions revoke [user]            sign out all sessions
nuvora pair <user> [--name Phone]        show a one-time pairing QR code in the terminal
nuvora devices list <user>               list paired devices
nuvora devices revoke <id>               remove a device (deletes its passkeys, signs it out)
nuvora service acl [--dry-run|--remove]  grant/remove the service account's folder access
nuvora doctor                            check the setup against the security checklist
nuvora audit [-n 50]                     show the audit log
nuvora --data-dir <dir> <command>        manage a specific installation
```

## Tests

```powershell
cd server
pytest
```

To refresh the lockfiles after changing dependencies in `pyproject.toml`:

```powershell
uv pip compile pyproject.toml --generate-hashes --python-version 3.11 --python-platform windows -o requirements.txt
uv pip compile pyproject.toml --extra dev --generate-hashes --python-version 3.11 --python-platform windows -o requirements-dev.txt
```

## Security checklist for your laptop

`nuvora doctor` checks most of these for you.

- [ ] BitLocker / Device encryption turned on
- [ ] Nuvora runs as a service under its own account (`Install-NuvoraService.ps1`)
- [ ] A passkey, and authenticator-app codes, for every user
- [ ] MFA on the account you use for Tailscale
- [ ] `tailscale serve` used, never `tailscale funnel`
- [ ] Only the folders you need are shared
- [ ] Windows Update and Defender on
