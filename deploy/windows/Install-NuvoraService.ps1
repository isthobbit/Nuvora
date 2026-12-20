#Requires -RunAsAdministrator
#Requires -Version 5.1
<#
.SYNOPSIS
    Installs Nuvora as a background service that runs under its own low-privilege Windows account.

.DESCRIPTION
    Operating-system containment for Nuvora (DESIGN.md section 5.4):

      * Creates a local account (default NuvoraSvc) with a random password nobody knows,
        hidden from the sign-in screen and not an administrator.
      * Installs the server into Program Files (only administrators can change it) from the
        hash-pinned lockfile server\requirements.txt.
      * Puts the database in a data folder that only SYSTEM, Administrators, the service
        account and you can open.
      * Gives the service account READ access to your shared folders and MODIFY access to
        the upload inbox only. Nothing else on the laptop is readable by it.
      * Gives that account "Log on as a batch job" (needed by the task) and denies it
        local, Remote Desktop and network sign-in.
      * Registers a scheduled task that starts Nuvora at boot (before anyone signs in) and
        restarts it if it stops.

    Run from an elevated PowerShell in the repository:
        .\deploy\windows\Install-NuvoraService.ps1 -Python "C:\Program Files\Python312\python.exe" `
            -PublicUrl https://laptop.tail1234.ts.net

    Safe to re-run (to upgrade, or after changing options). Undo with Uninstall-NuvoraService.ps1.

.PARAMETER Python
    python.exe of an *all-users* python.org install (3.11+). Not the Microsoft Store Python
    and not a per-user install: the service account can't run either.
    Install one with: winget install Python.Python.3.12 --scope machine

.PARAMETER Owner
    Your Windows account name. Gets access to the data folder so `nuvora` admin commands work
    without elevation, and decides the default inbox location.

.PARAMETER PublicUrl
    The address phones use, e.g. https://laptop.tail1234.ts.net. Used in pairing QR codes and
    added to the Host allow-list.

.PARAMETER MigrateFrom
    An existing data folder to copy the database from, e.g. "$env:LOCALAPPDATA\Nuvora".
    Stop any running `nuvora serve` first. Authenticator-app (TOTP) secrets are encrypted for
    your account and can't move: re-enrol them after installing. Passkeys keep working.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Python,
    [string] $Owner = $env:USERNAME,
    [string] $PublicUrl,
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'Nuvora'),
    [string] $DataDir = (Join-Path $env:ProgramData 'Nuvora'),
    [string] $InboxDir,
    [string] $Account = 'NuvoraSvc',
    [ValidateRange(1024, 65535)] [int] $Port = 8000,
    [string] $MigrateFrom
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$TaskName = 'Nuvora'
$Repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Server = Join-Path $Repo 'server'
$Dist = Join-Path $Repo 'web\dist'

function Step([string] $Message) { Write-Host "==> $Message" -ForegroundColor Cyan }

function Invoke-Checked([string] $Exe, [string[]] $Arguments) {
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Exe $($Arguments -join ' ') failed with exit code $LASTEXITCODE" }
}

function Write-Utf8NoBom([string] $Path, [string] $Text) {
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding $false))
}

# ------------------------------------------------------------------ checks
Step 'Checking prerequisites'
$PythonExe = (Resolve-Path $Python).Path
if ($PythonExe -like '*\WindowsApps\*') {
    throw 'Microsoft Store Python cannot run under another account. Install Python for all users: winget install Python.Python.3.12 --scope machine'
}
if ($PythonExe -like "$env:SystemDrive\Users\*") {
    throw 'This Python is installed inside a user profile, which the service account cannot read. Install Python for all users (into Program Files).'
}
$PyVersion = & $PythonExe -c "import sys; print('%d.%d' % sys.version_info[:2])"
if ([version]$PyVersion -lt [version]'3.11') { throw "Python 3.11 or newer is required (found $PyVersion)." }
if (-not (Test-Path (Join-Path $Dist 'index.html'))) {
    throw 'Build the web UI first:  cd web; npm ci; npm run build'
}
if ($PublicUrl -and $PublicUrl -notmatch '^https://[A-Za-z0-9.-]+/?$') {
    throw 'PublicUrl must look like https://laptop.tail1234.ts.net'
}
. (Join-Path $PSScriptRoot 'NuvoraTray.ps1')
# The tray icon keeps files in the venv open; it is started again at the end.
[void](Stop-NuvoraTray (Join-Path $InstallDir 'venv'))
$existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existing) {
    Step 'Stopping the existing Nuvora task'
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}
if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) {
    throw "Port $Port is in use. Stop any running 'nuvora serve' first."
}

try {
    $OwnerSid = (New-Object System.Security.Principal.NTAccount($Owner)).Translate(
        [System.Security.Principal.SecurityIdentifier]).Value
} catch {
    # Account names and profile folder names often differ (e.g. account "Escanor",
    # folder C:\Users\d13), so also accept the profile folder name.
    $byFolder = @(Get-CimInstance Win32_UserProfile | Where-Object { (Split-Path $_.LocalPath -Leaf) -eq $Owner })
    if ($byFolder.Count -ne 1) {
        $names = (Get-LocalUser | Where-Object Enabled | Select-Object -ExpandProperty Name) -join ', '
        throw "No Windows account named '$Owner'. Pass -Owner with your account name (local accounts here: $names)."
    }
    $OwnerSid = $byFolder[0].SID
}
$ownerProfileInfo = Get-CimInstance Win32_UserProfile | Where-Object SID -eq $OwnerSid
if (-not $ownerProfileInfo) { throw "Could not find the profile folder of $Owner." }
$OwnerProfile = $ownerProfileInfo.LocalPath
if (-not $InboxDir) { $InboxDir = Join-Path $OwnerProfile 'Nuvora Inbox' }

# ------------------------------------------------------------------ service account
Step "Creating the low-privilege account $Account"
$bytes = New-Object byte[] 48
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
# Random, never shown or stored by us (Task Scheduler keeps it in the LSA secret store).
$PlainPassword = [Convert]::ToBase64String($bytes) + 'aA1!'
$SecurePassword = ConvertTo-SecureString $PlainPassword -AsPlainText -Force
if (Get-LocalUser -Name $Account -ErrorAction SilentlyContinue) {
    Set-LocalUser -Name $Account -Password $SecurePassword
} else {
    New-LocalUser -Name $Account -Password $SecurePassword -PasswordNeverExpires -UserMayNotChangePassword `
        -AccountNeverExpires -FullName 'Nuvora service' `
        -Description 'Runs the Nuvora file server. Not for signing in.' | Out-Null
}
$UsersGroup = (Get-LocalGroup -SID 'S-1-5-32-545').Name
if (-not (Get-LocalGroupMember -Group $UsersGroup -Member $Account -ErrorAction SilentlyContinue)) {
    Add-LocalGroupMember -Group $UsersGroup -Member $Account
}
$AdminsGroup = (Get-LocalGroup -SID 'S-1-5-32-544').Name
if (Get-LocalGroupMember -Group $AdminsGroup -Member $Account -ErrorAction SilentlyContinue) {
    throw "$Account is an administrator. Remove it from $AdminsGroup and run this again."
}
$Hide = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
New-Item -Path $Hide -Force | Out-Null
New-ItemProperty -Path $Hide -Name $Account -Value 0 -PropertyType DWord -Force | Out-Null
# Task Scheduler does not grant "Log on as a batch job" by itself; also forbid every other way in.
. (Join-Path $PSScriptRoot 'NuvoraLsa.ps1')
$SvcSid = (Get-LocalUser -Name $Account).SID.Value
[NuvoraLsa]::Add($SvcSid, $NuvoraServiceRights)
Write-Host "    $Account may run the task, and cannot sign in locally, by Remote Desktop or over the network."

# ------------------------------------------------------------------ program files
Step "Installing Nuvora into $InstallDir"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$Venv = Join-Path $InstallDir 'venv'
if (Test-Path $Venv) { Remove-Item -Recurse -Force $Venv }
Invoke-Checked $PythonExe @('-m', 'venv', $Venv)
$VenvPython = Join-Path $Venv 'Scripts\python.exe'
Invoke-Checked $VenvPython @('-m', 'pip', 'install', '--disable-pip-version-check', '--quiet',
    '--require-hashes', '-r', (Join-Path $Server 'requirements.txt'))
Invoke-Checked $VenvPython @('-m', 'pip', 'install', '--disable-pip-version-check', '--quiet', '--no-deps', $Server)
$WebDir = Join-Path $InstallDir 'web'
robocopy $Dist $WebDir /MIR /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "Copying the web UI failed (robocopy exit $LASTEXITCODE)" }
$Nuvora = Join-Path $Venv 'Scripts\nuvora.exe'

# ------------------------------------------------------------------ data folder
Step "Preparing the private data folder $DataDir"
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
# Only SYSTEM, Administrators, the service account and the owner; no inheritance from
# ProgramData. Applied to the folder alone: (OI)(CI) flags on files would leave them unreadable.
Invoke-Checked icacls @($DataDir, '/inheritance:r', '/grant:r',
    '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F',
    "${Account}:(OI)(CI)M", "*${OwnerSid}:(OI)(CI)M", '/Q')
if ($MigrateFrom) {
    if (-not (Test-Path (Join-Path $MigrateFrom 'nuvora.db'))) {
        throw ("No nuvora.db in $MigrateFrom. With the Microsoft Store Python, Windows redirects " +
            "%LOCALAPPDATA% writes to $env:LOCALAPPDATA\Packages\PythonSoftwareFoundation.Python.*\LocalCache\Local\Nuvora. " +
            'Pass that folder instead, or leave out -MigrateFrom to start fresh. Re-running this script is safe.')
    }
    $source = (Resolve-Path $MigrateFrom).Path
    if (Test-Path (Join-Path $DataDir 'nuvora.db')) {
        throw "$DataDir already has a database; not overwriting it with $source."
    }
    Copy-Item (Join-Path $source 'nuvora.db*') $DataDir
    Write-Host "    Copied the database from $source (the original is left in place)."
}
# Everything inside inherits the folder's permissions (also repairs files from earlier runs).
if (Get-ChildItem -LiteralPath $DataDir -Force) {
    Invoke-Checked icacls @((Join-Path $DataDir '*'), '/reset', '/T', '/Q')
}

$hosts = @('127.0.0.1', 'localhost')
if ($PublicUrl) { $hosts += ([uri]$PublicUrl).Host }
$envLines = @(
    "# Written by Install-NuvoraService.ps1. Only administrators, $Account and $Owner can change this file.",
    "NUVORA_PORT=$Port",
    "NUVORA_WEB_DIST=$WebDir",
    "NUVORA_INBOX_DIR=$InboxDir",
    "NUVORA_SERVICE_ACCOUNT=$Account",
    "NUVORA_LOG_FILE=$(Join-Path $DataDir 'logs\nuvora.log')",
    "NUVORA_ALLOWED_HOSTS=$(ConvertTo-Json -Compress $hosts)"
)
if ($PublicUrl) { $envLines += "NUVORA_PUBLIC_URL=$($PublicUrl.TrimEnd('/'))" }
$EnvFile = Join-Path $DataDir 'nuvora.env'
if (Test-Path $EnvFile) { Copy-Item $EnvFile "$EnvFile.bak" -Force }
Write-Utf8NoBom $EnvFile (($envLines -join "`r`n") + "`r`n")

# So `nuvora` commands in new terminals manage this installation.
[Environment]::SetEnvironmentVariable('NUVORA_DATA_DIR', $DataDir, 'Machine')
$env:NUVORA_DATA_DIR = $DataDir

Invoke-Checked $Nuvora @('--data-dir', $DataDir, 'init')

# ------------------------------------------------------------------ folder permissions
Step 'Granting the service account access to shared folders (read) and the inbox (modify)'
New-Item -ItemType Directory -Force -Path $InboxDir | Out-Null
Invoke-Checked $Nuvora @('--data-dir', $DataDir, 'service', 'acl')

# ------------------------------------------------------------------ scheduled task
Step "Registering the '$TaskName' task (starts at boot, restarts on failure)"
$action = New-ScheduledTaskAction -Execute $Nuvora -Argument "--data-dir `"$DataDir`" serve" `
    -WorkingDirectory $DataDir
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
    -User "$env:COMPUTERNAME\$Account" -Password $PlainPassword -RunLevel Limited `
    -Description 'Nuvora private file server (runs as a low-privilege account).' -Force | Out-Null
Remove-Variable PlainPassword, SecurePassword
Start-ScheduledTask -TaskName $TaskName

Step 'Waiting for the server to answer'
$healthy = $false
for ($i = 0; $i -lt 30 -and -not $healthy; $i++) {
    Start-Sleep -Seconds 1
    try {
        $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 "http://127.0.0.1:$Port/api/health"
        $healthy = $r.StatusCode -eq 200
    } catch { }
}
if (-not $healthy) {
    $info = Get-ScheduledTaskInfo -TaskName $TaskName
    Write-Warning (("Nuvora did not answer on port $Port. Task result: 0x{0:X8} (0x00041303 = never started, " +
        "0x8007052F/0x80070569 = sign-in refused). Log: $(Join-Path $DataDir 'logs\nuvora.log')") -f $info.LastTaskResult)
    exit 1
}

Step 'Adding the tray icon (Start menu: Nuvora)'
Install-NuvoraTrayShortcut $InstallDir
Start-NuvoraTray

Write-Host ''
Write-Host "Nuvora is running as $Account on http://127.0.0.1:$Port" -ForegroundColor Green
Write-Host ''
Write-Host 'Next steps:'
Write-Host "  1. Put it on your tailnet (never use Funnel):"
Write-Host "       tailscale serve --bg --https=443 http://127.0.0.1:$Port"
Write-Host "  2. Open a NEW terminal (so NUVORA_DATA_DIR is set) and check the setup:"
Write-Host "       nuvora doctor"
Write-Host "  3. Share folders and pair your phone from the Nuvora icon by the clock"
Write-Host "     (or: nuvora root add Pictures `"$OwnerProfile\Pictures`")."
Write-Host "  4. On the phone, open Security and add a passkey."
if ($MigrateFrom) {
    Write-Host ''
    Write-Host 'Authenticator-app codes were encrypted for your own account. If you had them on, run'
    Write-Host '  nuvora user totp-off <name>   and set them up again on the Security page.'
}
