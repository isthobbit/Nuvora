"""Small Windows helpers for the tray: power, autostart, single instance, elevation."""

from __future__ import annotations

import ctypes
import json
import os
import sys
from ctypes import wintypes
from pathlib import Path

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE = "Nuvora Tray"
TASK_NAME = "Nuvora"

_ES_CONTINUOUS = 0x80000000
_ES_SYSTEM_REQUIRED = 0x00000001
_ERROR_ALREADY_EXISTS = 183


# ---- keep awake ----------------------------------------------------------------------

class _PowerStatus(ctypes.Structure):
    _fields_ = [("ACLineStatus", ctypes.c_ubyte), ("BatteryFlag", ctypes.c_ubyte),
                ("BatteryLifePercent", ctypes.c_ubyte), ("SystemStatusFlag", ctypes.c_ubyte),
                ("BatteryLifeTime", wintypes.DWORD), ("BatteryFullLifeTime", wintypes.DWORD)]


def on_ac_power() -> bool:
    status = _PowerStatus()
    if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(status)):
        return False
    return status.ACLineStatus == 1


def set_keep_awake(on: bool) -> None:
    """Stop (or allow again) idle sleep. Applies to the calling thread until changed;
    the lid and the power button still follow the Windows settings."""
    flags = _ES_CONTINUOUS | (_ES_SYSTEM_REQUIRED if on else 0)
    ctypes.windll.kernel32.SetThreadExecutionState(ctypes.c_uint(flags))


# ---- start with Windows --------------------------------------------------------------

def tray_command() -> str:
    """The command that starts this tray app: the installed launcher next to python."""
    scripts = Path(sys.executable).parent
    exe = scripts / "nuvora-tray.exe"
    if exe.is_file():
        return f'"{exe}" --background'
    return f'"{scripts / "pythonw.exe"}" -m nuvora.desktop.app --background'


def autostart_enabled() -> bool:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            winreg.QueryValueEx(key, RUN_VALUE)
        return True
    except OSError:
        return False


def set_autostart(on: bool) -> None:
    import winreg

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
        if on:
            winreg.SetValueEx(key, RUN_VALUE, 0, winreg.REG_SZ, tray_command())
        else:
            try:
                winreg.DeleteValue(key, RUN_VALUE)
            except FileNotFoundError:
                pass


# ---- one copy per user ---------------------------------------------------------------

_mutex = None


def claim_single_instance() -> bool:
    """False if the tray is already running in this Windows session."""
    global _mutex
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.restype = wintypes.HANDLE
    _mutex = kernel32.CreateMutexW(None, False, "Local\\NuvoraTray")
    return ctypes.get_last_error() != _ERROR_ALREADY_EXISTS


def message_box(text: str, title: str = "Nuvora") -> None:
    ctypes.windll.user32.MessageBoxW(None, text, title, 0x40)  # MB_ICONINFORMATION


def make_dpi_aware() -> None:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # system DPI aware: crisp, not blurry
    except (AttributeError, OSError):
        pass


# ---- restart the server (needs administrator: shows the UAC prompt) ------------------

def restart_server() -> bool:
    """Ask Windows to restart the Nuvora task as administrator. False if declined."""
    script = (f"Stop-ScheduledTask -TaskName '{TASK_NAME}' -ErrorAction SilentlyContinue; "
              "Get-Process -Name nuvora -ErrorAction SilentlyContinue | Stop-Process -Force; "
              "Start-Sleep -Seconds 1; "
              f"Start-ScheduledTask -TaskName '{TASK_NAME}'")
    params = f'-NoProfile -NonInteractive -WindowStyle Hidden -Command "{script}"'
    result = ctypes.windll.shell32.ShellExecuteW(None, "runas", "powershell.exe", params, None, 0)
    return result > 32  # <= 32 is an error, including "the user said no"


# ---- the tray's own settings ---------------------------------------------------------

def _state_file() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home())
    return Path(base) / "Nuvora Tray" / "settings.json"


def load_state() -> dict | None:
    try:
        return json.loads(_state_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def save_state(state: dict) -> None:
    path = _state_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    os.replace(tmp, path)
