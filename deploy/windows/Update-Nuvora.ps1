#Requires -RunAsAdministrator
#Requires -Version 5.1
<#
.SYNOPSIS
    Updates an installed Nuvora service to the code and web UI in this repository.

.DESCRIPTION
    Stops the service and the tray icon first (Windows can't replace files that are in
    use), installs the server package and the hash-pinned dependencies, copies the built
    web UI, starts the service again and checks that it answers, then brings the tray icon
    back. Settings, the database and your files are not touched.

    Build the web UI first if it changed:  cd web; npm ci; npm run build
#>
[CmdletBinding()]
param(
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'Nuvora'),
    [ValidateRange(1024, 65535)] [int] $Port = 8000
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$TaskName = 'Nuvora'
$Repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Server = Join-Path $Repo 'server'
$Dist = Join-Path $Repo 'web\dist'
$Venv = Join-Path $InstallDir 'venv'
$VenvPython = Join-Path $Venv 'Scripts\python.exe'

function Step([string] $Message) { Write-Host "==> $Message" -ForegroundColor Cyan }
. (Join-Path $PSScriptRoot 'NuvoraTray.ps1')

if (-not (Test-Path $VenvPython)) { throw "Nuvora is not installed in $InstallDir. Run Install-NuvoraService.ps1." }
if (-not (Test-Path (Join-Path $Dist 'index.html'))) { throw 'Build the web UI first:  cd web; npm ci; npm run build' }

Step 'Stopping Nuvora'
$trayWasRunning = Stop-NuvoraTray $Venv
$firstTray = -not (Test-Path $NuvoraShortcut)
Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
# The task restarts itself after failures, so also stop any copy that is still running.
for ($i = 0; $i -lt 10; $i++) {
    $running = @(Get-Process -Name nuvora -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path.StartsWith($Venv, [StringComparison]::OrdinalIgnoreCase) })
    if ($running.Count -eq 0) { break }
    $running | Stop-Process -Force
    Start-Sleep -Seconds 1
}

Step 'Installing the server'
$sitePackages = Join-Path $Venv 'Lib\site-packages'
# Leftovers of an interrupted pip run ("~uvora") make pip print warnings forever.
Get-ChildItem -LiteralPath $sitePackages -Filter '~*' -Force -ErrorAction SilentlyContinue |
    Remove-Item -Recurse -Force
& $VenvPython -m pip install --disable-pip-version-check --quiet --require-hashes -r (Join-Path $Server 'requirements.txt')
if ($LASTEXITCODE -ne 0) { throw 'Installing dependencies failed; Nuvora is stopped. Fix the error and run this again.' }
& $VenvPython -m pip install --disable-pip-version-check --quiet --no-deps $Server
if ($LASTEXITCODE -ne 0) { throw 'Installing Nuvora failed; it is stopped. Fix the error and run this again.' }
Remove-Item -Recurse -Force (Join-Path $Server 'build') -ErrorAction SilentlyContinue

Step 'Copying the web UI'
robocopy $Dist (Join-Path $InstallDir 'web') /MIR /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "Copying the web UI failed (robocopy exit $LASTEXITCODE)" }

Step 'Starting Nuvora'
Start-ScheduledTask -TaskName $TaskName
$healthy = $false
for ($i = 0; $i -lt 30 -and -not $healthy; $i++) {
    Start-Sleep -Seconds 1
    try {
        $healthy = (Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 "http://127.0.0.1:$Port/api/health").StatusCode -eq 200
    } catch { }
}
if (-not $healthy) {
    $log = Join-Path $env:ProgramData 'Nuvora\logs\nuvora.log'
    Write-Warning "Nuvora did not answer on port $Port. Check $log"
    exit 1
}
Step 'Updating the tray icon'
Install-NuvoraTrayShortcut $InstallDir
if ($trayWasRunning -or $firstTray) { Start-NuvoraTray }
if ($firstTray) {
    Write-Host '    New: the Nuvora icon by the clock (also in the Start menu). It manages folders,'
    Write-Host '    devices and phone pairing, and tells you if something needs attention.'
}
Write-Host 'Nuvora is updated and running.' -ForegroundColor Green
