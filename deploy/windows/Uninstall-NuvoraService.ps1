#Requires -RunAsAdministrator
#Requires -Version 5.1
<#
.SYNOPSIS
    Removes the Nuvora service installed by Install-NuvoraService.ps1.

.DESCRIPTION
    Stops and removes the scheduled task, takes the service account's access off your shared
    folders and inbox, deletes the account and its profile, and removes Program Files\Nuvora.
    Your shared folders and uploaded files are never touched.

    The data folder (database, thumbnails, logs) is kept unless you pass -RemoveData.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'Nuvora'),
    [string] $DataDir = (Join-Path $env:ProgramData 'Nuvora'),
    [string] $Account = 'NuvoraSvc',
    [switch] $RemoveData
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$TaskName = 'Nuvora'

function Step([string] $Message) { Write-Host "==> $Message" -ForegroundColor Cyan }

if (-not $PSCmdlet.ShouldProcess("Nuvora service ($Account, $InstallDir)", 'Uninstall')) { return }

Step 'Removing the tray icon and its Start menu entry'
. (Join-Path $PSScriptRoot 'NuvoraTray.ps1')
Remove-NuvoraTray (Join-Path $InstallDir 'venv')

if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Step 'Stopping and removing the scheduled task'
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}

$Nuvora = Join-Path $InstallDir 'venv\Scripts\nuvora.exe'
if ((Test-Path $Nuvora) -and (Test-Path (Join-Path $DataDir 'nuvora.db'))) {
    Step "Removing $Account's access to shared folders and the inbox"
    & $Nuvora --data-dir $DataDir service acl --account $Account --remove
    if ($LASTEXITCODE -ne 0) { Write-Warning 'Some folder permissions could not be removed; see above.' }
}

$user = Get-LocalUser -Name $Account -ErrorAction SilentlyContinue
if ($user) {
    Step "Deleting the account $Account, its logon rights and its profile"
    . (Join-Path $PSScriptRoot 'NuvoraLsa.ps1')
    [NuvoraLsa]::RemoveAll($user.SID.Value)
    Get-CimInstance Win32_UserProfile | Where-Object SID -eq $user.SID.Value | Remove-CimInstance
    Remove-LocalUser -Name $Account
}
$Hide = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
Remove-ItemProperty -Path $Hide -Name $Account -ErrorAction SilentlyContinue

if (Test-Path $InstallDir) {
    Step "Removing $InstallDir"
    Remove-Item -Recurse -Force $InstallDir
}
[Environment]::SetEnvironmentVariable('NUVORA_DATA_DIR', $null, 'Machine')

if ($RemoveData) {
    Step "Deleting the data folder $DataDir"
    Remove-Item -Recurse -Force $DataDir -ErrorAction SilentlyContinue
} else {
    Write-Host ''
    Write-Host "Kept the data folder $DataDir (database, thumbnails, logs)."
    Write-Host 'Authenticator-app secrets in it were encrypted for the deleted account and can no longer be read.'
}
Write-Host 'Nuvora service removed.' -ForegroundColor Green
