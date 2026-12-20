# Helpers for the Nuvora tray app, dot-sourced by the install, update and uninstall scripts.
# ASCII only: Windows PowerShell 5.1 reads files without a BOM as ANSI.

$NuvoraShortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Nuvora.lnk'

function Stop-NuvoraTray([string] $Venv) {
    # Returns $true if a copy was running. Windows can't replace the venv's files while it runs.
    $exe = Join-Path $Venv 'Scripts\nuvora-tray.exe'
    $running = @(Get-Process -Name nuvora-tray -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path -ieq $exe })
    foreach ($p in $running) {
        # /T: the launcher's python child goes too.
        & taskkill.exe /PID $p.Id /T /F 2>&1 | Out-Null
    }
    return ($running.Count -gt 0)
}

function Install-NuvoraTrayShortcut([string] $InstallDir) {
    $venvPython = Join-Path $InstallDir 'venv\Scripts\python.exe'
    $exe = Join-Path $InstallDir 'venv\Scripts\nuvora-tray.exe'
    $ico = Join-Path $InstallDir 'nuvora.ico'
    & $venvPython -m nuvora.desktop.icon $ico
    $shell = New-Object -ComObject WScript.Shell
    $link = $shell.CreateShortcut($NuvoraShortcut)
    $link.TargetPath = $exe
    $link.WorkingDirectory = $InstallDir
    $link.Description = 'Nuvora: status, shared folders, devices and phone pairing'
    if (Test-Path $ico) { $link.IconLocation = "$ico,0" }
    $link.Save()
}

function Start-NuvoraTray {
    # This script runs elevated; started directly, the tray would be elevated too. Explorer
    # starts it as the signed-in user, with normal rights.
    if (Test-Path $NuvoraShortcut) { & explorer.exe $NuvoraShortcut }
}

function Remove-NuvoraTray([string] $Venv) {
    [void](Stop-NuvoraTray $Venv)
    Remove-Item -LiteralPath $NuvoraShortcut -Force -ErrorAction SilentlyContinue
    # Start-with-Windows entry of the user running this script (the tray's own setting).
    Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' `
        -Name 'Nuvora Tray' -ErrorAction SilentlyContinue
}
