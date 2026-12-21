"""Nuvora tray app: an icon by the clock plus a small window for everyday management.

Threads: Tkinter owns the main thread; pystray runs the icon on its own thread; a
poller checks the server, Tailscale and new alerts. Anything that touches Tk is sent
to the main thread through `self.events`, because Tk is not thread-safe.
"""

from __future__ import annotations

import base64
import io
import os
import queue
import sqlite3
import sys
import threading
import time
import tkinter as tk
import webbrowser
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from tkinter import font as tkfont

import pystray
import segno

from nuvora import admin, doctor
from nuvora.config import Settings, load_settings
from nuvora.desktop import icon, ops, winsys

POLL_SECONDS = 10
TAILSCALE_EVERY = 3  # polls
KEEP_AWAKE_SECONDS = 60
PAD = 8


def _when(ts: float | None) -> str:
    if not ts:
        return "never"
    d = datetime.fromtimestamp(ts)
    return d.strftime("%H:%M today") if d.date() == datetime.now().date() else d.strftime("%d %b %Y")


class TrayApp:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.events: queue.Queue[Callable[[], None]] = queue.Queue()
        self.stop = threading.Event()
        self.poke = threading.Event()

        state = winsys.load_state()
        if state is None:  # first run: start with Windows by default
            state = {"keep_awake": False, "alerts_seen": None}
            try:
                winsys.set_autostart(True)
            except OSError:
                pass
        self.state = state
        self._save()
        self.autostart = winsys.autostart_enabled()
        self.keep_awake_active = False

        self.watch = ops.ServerWatch()
        self.tailscale = "unknown"

        self.root = tk.Tk()
        self.root.withdraw()
        self.root.title("Nuvora")
        self.root.protocol("WM_DELETE_WINDOW", self.root.withdraw)
        self._icon_photo = tk.PhotoImage(data=self._png(icon.image("ok", 64)))
        self.root.iconphoto(True, self._icon_photo)
        self.window_built = False
        self.pair_window: PairWindow | None = None

        self.icon = pystray.Icon("Nuvora", icon.image("unknown"), "Nuvora: checking...",
                                 menu=self._menu())

    # ---- plumbing ------------------------------------------------------------------

    @staticmethod
    def _png(img) -> str:
        buf = io.BytesIO()
        img.save(buf, "PNG")
        return base64.b64encode(buf.getvalue()).decode()

    def _save(self) -> None:
        try:
            winsys.save_state(self.state)
        except OSError:
            pass

    def _later(self, fn: Callable[[], None]) -> Callable:
        """A pystray callback that runs `fn` on the Tk thread."""
        return lambda _icon, _item: self.events.put(fn)

    def _pump(self) -> None:
        while True:
            try:
                fn = self.events.get_nowait()
            except queue.Empty:
                break
            try:
                fn()
            except Exception as exc:  # keep the tray alive whatever one action does
                messagebox.showerror("Nuvora", f"Something went wrong:\n{exc}")
        if not self.stop.is_set():
            self.root.after(100, self._pump)

    def _db(self) -> sqlite3.Connection:
        return ops.connect(self.settings)

    @property
    def server_ok(self) -> bool | None:
        return self.watch.ok

    # ---- tray icon -----------------------------------------------------------------

    def _menu(self) -> pystray.Menu:
        item = pystray.MenuItem
        return pystray.Menu(
            item("Open Nuvora", self._later(self.show), default=True),
            item("Open in browser", self._later(self.open_browser)),
            item("Pair a phone...", self._later(self.pair)),
            pystray.Menu.SEPARATOR,
            item("Keep awake while plugged in", self._later(self.toggle_keep_awake),
                 checked=lambda _i: bool(self.state.get("keep_awake"))),
            item("Start with Windows", self._later(self.toggle_autostart),
                 checked=lambda _i: self.autostart),
            item("Restart server...", self._later(self.restart_server)),
            pystray.Menu.SEPARATOR,
            item("Quit tray icon", self._later(self.quit)),
        )

    def _set_icon(self) -> None:
        if self.server_ok is None:
            state, text = "unknown", "checking..."
        elif not self.server_ok:
            state, text = "down", "server not responding"
        elif self.tailscale != "connected":
            state, text = "warn", "running, but Tailscale is off (only this laptop can reach it)"
        else:
            state, text = "ok", "running"
        self.icon.icon = icon.image(state)
        self.icon.title = f"Nuvora: {text}"[:127]

    def _notify(self, text: str, title: str = "Nuvora") -> None:
        try:
            self.icon.notify(text, title)
        except Exception:  # notifications are best effort
            pass

    # ---- background checks -----------------------------------------------------------

    def _poll_loop(self) -> None:
        n = 0
        while not self.stop.is_set():
            ok = ops.server_running(self.settings)
            checked = time.time()  # after the reply, so a sleep during the check shows up
            ts = ops.tailscale_state() if n % TAILSCALE_EVERY == 0 else None
            self.events.put(lambda ok=ok, at=checked, ts=ts: self._on_status(ok, at, ts))
            self._check_alerts()
            n += 1
            self.poke.wait(POLL_SECONDS)
            self.poke.clear()

    def _check_alerts(self) -> None:
        try:
            conn = self._db()
        except ops.DeskError:
            return
        try:
            seen = self.state.get("alerts_seen")
            if seen is None:  # first run: don't replay history
                from nuvora import alerts

                top, rows = alerts.latest_id(conn), []
            else:
                rows, top = ops.new_alerts(conn, int(seen))
        except (ops.DeskError, sqlite3.Error):
            return
        finally:
            conn.close()
        self.events.put(lambda: self._on_alerts(rows, top))

    def _on_status(self, ok: bool, checked: float, tailscale: str | None) -> None:
        change = self.watch.update(ok, checked)
        if tailscale is not None:
            self.tailscale = tailscale
        if change == "down":
            self._notify("Nuvora stopped responding. Phones can't reach your files right now.")
        elif change == "up":
            self._notify("Nuvora is running again.")
        self._set_icon()
        if self.window_built:
            self.status_tab.refresh_live()

    def _on_alerts(self, rows, top: int) -> None:
        self.state["alerts_seen"] = top
        self._save()
        if not rows:
            return
        warnings = [r for r in rows if r.severity == "warning"]
        if len(rows) <= 2:
            for r in rows:
                self._notify(r.message, "Nuvora security" if r.severity == "warning" else "Nuvora")
        else:
            title = "Nuvora security" if warnings else "Nuvora"
            self._notify(f"{len(rows)} new events, e.g. {rows[-1].message}. "
                         "Open Nuvora > Activity for details.", title)
        if self.window_built:
            self.activity_tab.refresh()

    def _keep_awake_tick(self) -> None:
        want = bool(self.state.get("keep_awake")) and winsys.on_ac_power()
        if want != self.keep_awake_active:
            winsys.set_keep_awake(want)  # main thread, which lives as long as the app
            self.keep_awake_active = want
            if self.window_built:
                self.status_tab.refresh_live()
        if not self.stop.is_set():
            self.root.after(KEEP_AWAKE_SECONDS * 1000, self._keep_awake_tick)

    # ---- actions -----------------------------------------------------------------------

    def show(self, tab: int | None = None) -> None:
        if not self.window_built:
            self._build_window()
        if tab is not None:
            self.tabs.select(tab)
        self.root.deiconify()
        self.root.lift()
        self.root.attributes("-topmost", True)
        self.root.after(200, lambda: self.root.attributes("-topmost", False))
        self.root.focus_force()
        self._refresh_current_tab()

    def address(self) -> str:
        return self.settings.public_url or f"http://127.0.0.1:{self.settings.port}"

    def open_browser(self) -> None:
        webbrowser.open(self.address())

    def pair(self) -> None:
        if self.pair_window and self.pair_window.top.winfo_exists():
            self.pair_window.top.lift()
            self.pair_window.top.focus_force()
            return
        self.pair_window = PairWindow(self)

    def toggle_keep_awake(self) -> None:
        self.state["keep_awake"] = not self.state.get("keep_awake")
        self._save()
        want = bool(self.state["keep_awake"]) and winsys.on_ac_power()
        winsys.set_keep_awake(want)
        self.keep_awake_active = want
        self.icon.update_menu()
        if self.window_built:
            self.status_tab.sync_toggles()
            self.status_tab.refresh_live()

    def toggle_autostart(self) -> None:
        try:
            winsys.set_autostart(not self.autostart)
        except OSError as exc:
            messagebox.showerror("Nuvora", f"Couldn't change the startup setting:\n{exc}")
        self.autostart = winsys.autostart_enabled()
        self.icon.update_menu()
        if self.window_built:
            self.status_tab.sync_toggles()

    def restart_server(self) -> None:
        if not messagebox.askyesno(
                "Restart Nuvora",
                "Restart the Nuvora server?\n\nWindows will ask for administrator permission. "
                "Phones will be disconnected for a few seconds."):
            return
        if winsys.restart_server():
            self.watch.reset()
            self._set_icon()
            self.root.after(6000, self.poke.set)
        else:
            messagebox.showinfo("Nuvora", "The server was not restarted.")

    def quit(self) -> None:
        self.stop.set()
        self.poke.set()
        if self.pair_window:
            self.pair_window.close()
        winsys.set_keep_awake(False)
        self.icon.stop()
        self.root.after(50, self.root.destroy)

    # ---- window ------------------------------------------------------------------------

    def _build_window(self) -> None:
        root = self.root
        # ttk's default row height is fixed in pixels and clips text on scaled displays.
        line = tkfont.nametofont("TkDefaultFont").metrics("linespace")
        ttk.Style(root).configure("Treeview", rowheight=int(line * 1.5))
        root.geometry("760x540")
        root.minsize(600, 420)
        base = ttk.Frame(root, padding=PAD)
        base.pack(fill="both", expand=True)
        self.tabs = ttk.Notebook(base)
        self.tabs.pack(fill="both", expand=True)
        self.status_tab = StatusTab(self, self.tabs)
        self.folders_tab = FoldersTab(self, self.tabs)
        self.devices_tab = DevicesTab(self, self.tabs)
        self.activity_tab = ActivityTab(self, self.tabs)
        for tab, label in ((self.status_tab, "Status"), (self.folders_tab, "Shared folders"),
                           (self.devices_tab, "Devices"), (self.activity_tab, "Activity")):
            self.tabs.add(tab.frame, text=label)
        self.tabs.bind("<<NotebookTabChanged>>", lambda _e: self._refresh_current_tab())
        self.window_built = True

    def _refresh_current_tab(self) -> None:
        if not self.window_built:
            return
        tabs = [self.status_tab, self.folders_tab, self.devices_tab, self.activity_tab]
        tabs[self.tabs.index(self.tabs.select())].refresh()

    # ---- run ---------------------------------------------------------------------------

    def run(self, show: bool) -> None:
        if show:
            self.root.after(300, self.show)
        threading.Thread(target=self.icon.run, name="tray-icon", daemon=True).start()
        threading.Thread(target=self._poll_loop, name="tray-poll", daemon=True).start()
        self.root.after(100, self._pump)
        self.root.after(1000, self._keep_awake_tick)
        self.root.mainloop()


# ---- tabs ------------------------------------------------------------------------------

class _Tab:
    def __init__(self, app: TrayApp, parent: ttk.Notebook) -> None:
        self.app = app
        self.frame = ttk.Frame(parent, padding=PAD * 1.5)

    def refresh(self) -> None:
        pass

    def _with_db(self, fn: Callable[[sqlite3.Connection], object]):
        try:
            conn = self.app._db()
        except ops.DeskError as exc:
            messagebox.showerror("Nuvora", str(exc))
            return None
        try:
            return fn(conn)
        except (admin.AdminError, ops.DeskError) as exc:
            messagebox.showerror("Nuvora", str(exc))
            return None
        except sqlite3.Error as exc:
            messagebox.showerror("Nuvora", f"Database error: {exc}")
            return None
        finally:
            conn.close()

    @staticmethod
    def _tree(parent, columns: list[tuple[str, str, int]]) -> ttk.Treeview:
        box = ttk.Frame(parent)
        box.pack(fill="both", expand=True, pady=(0, PAD))
        tree = ttk.Treeview(box, columns=[c[0] for c in columns], show="headings",
                            selectmode="browse")
        for key, label, width in columns:
            tree.heading(key, text=label, anchor="w")
            tree.column(key, width=width, anchor="w", stretch=key == columns[-1][0] or width > 200)
        bar = ttk.Scrollbar(box, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=bar.set)
        tree.pack(side="left", fill="both", expand=True)
        bar.pack(side="right", fill="y")
        return tree


class StatusTab(_Tab):
    def __init__(self, app: TrayApp, parent: ttk.Notebook) -> None:
        super().__init__(app, parent)
        f = self.frame
        f.columnconfigure(1, weight=1)

        def row(r: int, label: str) -> ttk.Frame:
            ttk.Label(f, text=label, foreground="#555").grid(row=r, column=0, sticky="nw",
                                                             padx=(0, PAD * 2), pady=4)
            cell = ttk.Frame(f)
            cell.grid(row=r, column=1, sticky="w", pady=4)
            return cell

        cell = row(0, "Server")
        self.server = ttk.Label(cell, text="checking...")
        self.server.pack(side="left")
        ttk.Button(cell, text="Restart...", command=app.restart_server).pack(side="left", padx=PAD)

        cell = row(1, "Phone address")
        self.address = ttk.Label(cell, text=app.address())
        self.address.pack(side="left")
        ttk.Button(cell, text="Copy", command=self._copy).pack(side="left", padx=(PAD, 0))
        ttk.Button(cell, text="Open", command=app.open_browser).pack(side="left", padx=(4, 0))

        cell = row(2, "Tailscale")
        self.tailscale = ttk.Label(cell, text="checking...")
        self.tailscale.pack(side="left")

        cell = row(3, "Sleep")
        self.keep_var = tk.BooleanVar(value=bool(app.state.get("keep_awake")))
        ttk.Checkbutton(cell, text="Keep the laptop awake while it's plugged in",
                        variable=self.keep_var, command=app.toggle_keep_awake).pack(anchor="w")
        self.keep_note = ttk.Label(cell, foreground="#666", wraplength=440)
        self.keep_note.pack(anchor="w")

        cell = row(4, "Startup")
        self.auto_var = tk.BooleanVar(value=app.autostart)
        ttk.Checkbutton(cell, text="Show this icon when I sign in to Windows",
                        variable=self.auto_var, command=app.toggle_autostart).pack(anchor="w")

        check = ttk.LabelFrame(f, text="Security check", padding=PAD)
        check.grid(row=5, column=0, columnspan=2, sticky="nsew", pady=(PAD * 2, 0))
        f.rowconfigure(5, weight=1)
        top = ttk.Frame(check)
        top.pack(fill="x")
        self.run_btn = ttk.Button(top, text="Run check", command=self._run_check)
        self.run_btn.pack(side="left")
        self.summary = ttk.Label(top, text="  Checks the setup against Nuvora's security checklist.")
        self.summary.pack(side="left")
        self.results = tk.Text(check, height=6, wrap="word", relief="flat",
                               background=f.winfo_toplevel().cget("background"))
        self.results.pack(fill="both", expand=True, pady=(PAD, 0))
        self.results.tag_configure("FAIL", foreground="#b91c1c")
        self.results.tag_configure("warn", foreground="#b45309")
        self.results.tag_configure("ok", foreground="#0f766e")
        self.results.tag_configure("info", foreground="#555")
        self.results.configure(state="disabled")

    def _copy(self) -> None:
        self.app.root.clipboard_clear()
        self.app.root.clipboard_append(self.app.address())

    def sync_toggles(self) -> None:
        self.keep_var.set(bool(self.app.state.get("keep_awake")))
        self.auto_var.set(self.app.autostart)

    def refresh(self) -> None:
        self.sync_toggles()
        self.refresh_live()

    def refresh_live(self) -> None:
        app = self.app
        if app.server_ok is None:
            self.server.configure(text="checking...", foreground="#555")
        elif app.server_ok:
            self.server.configure(text="● Running", foreground="#0f766e")
        else:
            self.server.configure(text="● Not responding", foreground="#b91c1c")
        self.tailscale.configure(**{
            "connected": {"text": "● Connected: your phone can reach Nuvora from anywhere",
                          "foreground": "#0f766e"},
            "disconnected": {"text": "● Not connected: phones can't reach Nuvora",
                             "foreground": "#b45309"},
            "missing": {"text": "Not installed", "foreground": "#b45309"},
        }.get(app.tailscale, {"text": "checking...", "foreground": "#555"}))
        if not app.state.get("keep_awake"):
            note = "Off: the laptop sleeps as usual, and phones can't reach it while it sleeps."
        elif app.keep_awake_active:
            note = "Keeping awake now. Closing the lid still puts it to sleep."
        else:
            note = "On battery: sleeping as usual until it's plugged in."
        self.keep_note.configure(text=note)

    def _run_check(self) -> None:
        self.run_btn.configure(state="disabled")
        self.summary.configure(text="  Checking...")

        def work() -> None:
            try:
                conn = ops.connect(self.app.settings)
                try:
                    checks = doctor.run(self.app.settings, conn)
                finally:
                    conn.close()
            except Exception as exc:
                self.app.events.put(lambda exc=exc: self._show_checks(None, str(exc)))
                return
            self.app.events.put(lambda: self._show_checks(checks, None))

        threading.Thread(target=work, daemon=True).start()

    def _show_checks(self, checks, error: str | None) -> None:
        self.run_btn.configure(state="normal")
        self.results.configure(state="normal")
        self.results.delete("1.0", "end")
        if error:
            self.summary.configure(text=f"  Couldn't run the check: {error}")
        else:
            failed = sum(c.status == doctor.FAIL for c in checks)
            warned = sum(c.status == doctor.WARN for c in checks)
            self.summary.configure(text=f"  {failed} problem(s), {warned} warning(s)")
            order = {doctor.FAIL: 0, doctor.WARN: 1, doctor.INFO: 2, doctor.OK: 3}
            marks = {doctor.FAIL: "✖", doctor.WARN: "!", doctor.INFO: "i", doctor.OK: "✔"}
            for c in sorted(checks, key=lambda c: order.get(c.status, 9)):
                self.results.insert("end", f"{marks.get(c.status, '?')}  {c.title}\n", c.status)
                if c.detail and c.status in (doctor.FAIL, doctor.WARN):
                    self.results.insert("end", f"    {c.detail}\n", "info")
        self.results.configure(state="disabled")


class FoldersTab(_Tab):
    def __init__(self, app: TrayApp, parent: ttk.Notebook) -> None:
        super().__init__(app, parent)
        ttk.Label(self.frame, wraplength=640, text=(
            "Phones can view and download these folders. Nothing on them can be changed "
            "from a phone: uploads go to your Nuvora Inbox.")).pack(anchor="w", pady=(0, PAD))
        self.tree = self._tree(self.frame, [("name", "Name", 160), ("path", "Folder", 420)])
        self.tree.bind("<Double-1>", lambda _e: self._open())
        bar = ttk.Frame(self.frame)
        bar.pack(fill="x")
        ttk.Button(bar, text="Share a folder...", command=self._add).pack(side="left")
        ttk.Button(bar, text="Stop sharing", command=self._remove).pack(side="left", padx=PAD)
        ttk.Button(bar, text="Open in Explorer", command=self._open).pack(side="left")

    def refresh(self) -> None:
        rows = self._with_db(ops.folders)
        if rows is None:
            return
        self.tree.delete(*self.tree.get_children())
        for r in rows:
            path = r.path if r.exists else f"{r.path}   (missing)"
            self.tree.insert("", "end", iid=r.name, values=(r.name, path))

    def _selected(self) -> str | None:
        sel = self.tree.selection()
        return sel[0] if sel else None

    def _add(self) -> None:
        picked = filedialog.askdirectory(parent=self.app.root, title="Choose a folder to share",
                                         mustexist=True, initialdir=str(Path.home()))
        if not picked:
            return
        path = Path(picked)
        suggested = self._with_db(lambda c: ops.suggest_name(c, path))
        if suggested is None:
            return
        name = simpledialog.askstring("Share a folder", f"Name shown on your phone for\n{path}:",
                                      initialvalue=suggested, parent=self.app.root)
        if not name or not name.strip():
            return
        result = self._with_db(lambda c: ops.share_folder(self.app.settings, c, path, name.strip()))
        if result is None:
            return
        shared, warnings = result
        self.refresh()
        text = f"'{shared}' is shared. It appears on your phone now, and in search after the next scan."
        if warnings:
            text += "\n\nBut:\n" + "\n".join(warnings)
            messagebox.showwarning("Nuvora", text)
        else:
            messagebox.showinfo("Nuvora", text)

    def _remove(self) -> None:
        name = self._selected()
        if not name:
            messagebox.showinfo("Nuvora", "Select a folder first.")
            return
        if not messagebox.askyesno("Stop sharing", f"Stop sharing '{name}'?\n\nThe folder and its "
                                   "files stay on this laptop; phones just can't see them anymore."):
            return
        warnings = self._with_db(lambda c: ops.unshare_folder(self.app.settings, c, name))
        if warnings is None:
            return
        self.refresh()
        if warnings:
            messagebox.showwarning("Nuvora", "\n".join(warnings))

    def _open(self) -> None:
        name = self._selected()
        if not name:
            return
        path = self.tree.set(name, "path").removesuffix("   (missing)")
        if Path(path).is_dir():
            os.startfile(path)  # noqa: S606 (a folder we list ourselves)


class DevicesTab(_Tab):
    def __init__(self, app: TrayApp, parent: ttk.Notebook) -> None:
        super().__init__(app, parent)
        ttk.Label(self.frame, wraplength=640, text=(
            "Phones and browsers that are signed in to your account. Remove one you've lost "
            "or no longer use: it is signed out at once and its passkey stops working.")
                  ).pack(anchor="w", pady=(0, PAD))
        self.tree = self._tree(self.frame, [("name", "Device", 220), ("passkey", "Passkey", 90),
                                            ("added", "Added", 120), ("seen", "Last used", 140)])
        bar = ttk.Frame(self.frame)
        bar.pack(fill="x")
        ttk.Button(bar, text="Pair a phone...", command=app.pair).pack(side="left")
        ttk.Button(bar, text="Remove device", command=self._remove).pack(side="left", padx=PAD)

    def refresh(self) -> None:
        rows = self._with_db(ops.devices)
        if rows is None:
            return
        self.tree.delete(*self.tree.get_children())
        for d in rows:
            self.tree.insert("", "end", iid=str(d.id), values=(
                d.name, "Yes" if d.passkeys else "No", _when(d.created_at), _when(d.last_seen_at)))

    def _remove(self) -> None:
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Nuvora", "Select a device first.")
            return
        name = self.tree.set(sel[0], "name")
        if not messagebox.askyesno("Remove device", f"Remove '{name}'?\n\nIt is signed out now "
                                   "and has to be paired again to get back in."):
            return
        if self._with_db(lambda c: ops.remove_device(c, int(sel[0])) or True):
            self.refresh()


class ActivityTab(_Tab):
    def __init__(self, app: TrayApp, parent: ttk.Notebook) -> None:
        super().__init__(app, parent)
        ttk.Label(self.frame, wraplength=640, text=(
            "Recent security events for your account. You also get a notification for each "
            "new one while this icon is running.")).pack(anchor="w", pady=(0, PAD))
        self.tree = self._tree(self.frame, [("when", "When", 140), ("what", "What", 480)])
        self.tree.tag_configure("warning", foreground="#b91c1c")

    def refresh(self) -> None:
        rows = self._with_db(ops.recent_alerts)
        if rows is None:
            return
        self.tree.delete(*self.tree.get_children())
        for r in rows:
            when = datetime.fromtimestamp(r.ts).strftime("%d %b %H:%M")
            mark = "⚠ " if r.severity == "warning" else ""
            self.tree.insert("", "end", values=(when, mark + r.message), tags=(r.severity,))


# ---- pairing window ----------------------------------------------------------------------

class PairWindow:
    def __init__(self, app: TrayApp) -> None:
        self.app = app
        self.pairing: ops.Pairing | None = None
        self.top = tk.Toplevel(app.root)
        self.top.title("Pair a phone")
        self.top.resizable(False, False)
        self.top.protocol("WM_DELETE_WINDOW", self.close)
        self.body = ttk.Frame(self.top, padding=PAD * 2)
        self.body.pack(fill="both", expand=True)
        self._ask_name()
        self.top.lift()
        self.top.focus_force()

    def _clear(self) -> None:
        for w in self.body.winfo_children():
            w.destroy()

    def _ask_name(self) -> None:
        self._clear()
        ttk.Label(self.body, text="Name for the phone (shown in your device list):").pack(anchor="w")
        self.name_var = tk.StringVar(value="Phone")
        entry = ttk.Entry(self.body, textvariable=self.name_var, width=32)
        entry.pack(anchor="w", pady=PAD)
        entry.focus_set()
        entry.select_range(0, "end")
        entry.bind("<Return>", lambda _e: self._create())
        ttk.Button(self.body, text="Show QR code", command=self._create).pack(anchor="w")

    def _create(self) -> None:
        try:
            conn = self.app._db()
            try:
                self.pairing = ops.start_pairing(self.app.settings, conn, self.name_var.get())
            finally:
                conn.close()
        except (ops.DeskError, admin.AdminError, sqlite3.Error) as exc:
            messagebox.showerror("Nuvora", str(exc), parent=self.top)
            return
        self._show_code()

    def _show_code(self) -> None:
        self._clear()
        assert self.pairing is not None
        buf = io.BytesIO()
        segno.make(self.pairing.url, error="m").save(buf, kind="png", scale=6, border=3)
        self.qr = tk.PhotoImage(data=base64.b64encode(buf.getvalue()).decode())
        ttk.Label(self.body, image=self.qr).pack()
        until = datetime.fromtimestamp(self.pairing.expires_at).strftime("%H:%M")
        ttk.Label(self.body, justify="center", wraplength=340, text=(
            "Point the phone's camera at this code and open the link.\n"
            f"It works once, until {until}. Anyone who scans it can sign in as you, "
            "so don't share it or leave it on screen.")).pack(pady=(PAD, 0))
        self.status = ttk.Label(self.body, text="Waiting for the phone...", foreground="#555")
        self.status.pack(pady=(PAD, 0))
        self.top.after(2000, self._watch)

    def _watch(self) -> None:
        if not self.top.winfo_exists() or self.pairing is None:
            return
        try:
            conn = self.app._db()
            try:
                state = ops.pairing_state(conn, self.pairing)
            finally:
                conn.close()
        except (ops.DeskError, sqlite3.Error):
            state = "waiting"
        if state == "waiting":
            self.top.after(2000, self._watch)
            return
        self._clear()
        if state == "used":
            self.pairing = None
            ttk.Label(self.body, text="✔  Paired. The phone is signed in.",
                      foreground="#0f766e").pack(pady=PAD)
            ttk.Label(self.body, wraplength=340, text=(
                "Next, on the phone: Security > Add passkey here, so it can sign in "
                "with your fingerprint or screen lock.")).pack()
            ttk.Button(self.body, text="Close", command=self.close).pack(pady=(PAD * 2, 0))
            if self.app.window_built:
                self.app.devices_tab.refresh()
        else:
            self.pairing = None
            ttk.Label(self.body, text="The code expired.").pack(pady=PAD)
            ttk.Button(self.body, text="New code", command=self._ask_name).pack()

    def close(self) -> None:
        if self.pairing is not None:  # shown but never used: make it worthless now
            try:
                conn = self.app._db()
                try:
                    ops.cancel_pairing(conn, self.pairing)
                finally:
                    conn.close()
            except (ops.DeskError, sqlite3.Error):
                pass
            self.pairing = None
        if self.top.winfo_exists():
            self.top.destroy()


def main() -> int:
    if sys.platform != "win32":
        print("The Nuvora tray app runs on Windows only.", file=sys.stderr)
        return 1
    if not winsys.claim_single_instance():
        winsys.message_box("Nuvora is already running. Look for its icon by the clock "
                           "(you may need to click the ^ arrow).")
        return 0
    winsys.make_dpi_aware()
    settings = load_settings()
    # Started with Windows: just the icon. Opened from the Start menu: the window too.
    TrayApp(settings).run(show="--background" not in sys.argv[1:])
    return 0


if __name__ == "__main__":
    sys.exit(main())
