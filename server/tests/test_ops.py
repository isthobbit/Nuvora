"""DPAPI, challenge store, Defender output parsing, NTFS plans, doctor, settings and migrations."""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import pytest

from nuvora import av, db, doctor, dpapi, winacl
from nuvora.challenges import ChallengeStore
from nuvora.config import Settings, load_settings

from .conftest import Env


def test_dpapi_roundtrip_and_tamper():
    blob = dpapi.protect(b"JBSWY3DPEHPK3PXP")
    assert b"JBSWY3DPEHPK3PXP".decode() not in blob
    assert dpapi.unprotect(blob) == b"JBSWY3DPEHPK3PXP"
    if sys.platform == "win32":
        assert blob.startswith("dpapi:")
        raw = bytearray(__import__("base64").b64decode(blob[6:]))
        raw[-5] ^= 0xFF
        with pytest.raises(dpapi.SecretUnavailable):
            dpapi.unprotect("dpapi:" + __import__("base64").b64encode(bytes(raw)).decode())
    with pytest.raises(dpapi.SecretUnavailable):
        dpapi.unprotect("garbage")


def test_challenge_store():
    store = ChallengeStore(ttl_seconds=60, max_items=3)
    h = store.put("login", {"x": 1})
    assert store.take(h, "register") is None  # wrong purpose also consumes it
    h = store.put("login", {"x": 1})
    assert store.take(h, "login") == {"x": 1}
    assert store.take(h, "login") is None  # single use
    handles = [store.put("p", {"i": i}) for i in range(5)]
    assert store.take(handles[0], "p") is None  # evicted (bounded memory)
    assert store.take(handles[-1], "p") == {"i": 4}
    short = ChallengeStore(ttl_seconds=0.01)
    h = short.put("p", {})
    time.sleep(0.05)
    assert short.take(h, "p") is None


@pytest.mark.parametrize("code,out,expected", [
    (0, "Scan starting...\nScanning C:\\x found no threats.", av.ScanResult.CLEAN),
    (2, "Scanning C:\\x found 1 threats.", av.ScanResult.THREAT),
    (2, "CmdTool: Failed with hr = 0x80508023.", av.ScanResult.ERROR),
    (0, "", av.ScanResult.ERROR),
])
def test_defender_output_parsing(monkeypatch, tmp_path, code, out, expected):
    def fake_run(cmd, **kw):
        assert cmd[1:4] == ["-Scan", "-ScanType", "3"] and "-DisableRemediation" in cmd
        return subprocess.CompletedProcess(cmd, code, out, "")
    monkeypatch.setattr(av.subprocess, "run", fake_run)
    assert av.scan_file(Path("MpCmdRun.exe"), tmp_path / "f.part", 5)[0] is expected


def test_defender_timeout(monkeypatch, tmp_path):
    def slow(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 5)
    monkeypatch.setattr(av.subprocess, "run", slow)
    assert av.scan_file(Path("MpCmdRun.exe"), tmp_path / "f", 5)[0] is av.ScanResult.ERROR


def test_acl_plan_is_least_privilege(tmp_path):
    cmds = winacl.plan("NuvoraSvc", [tmp_path / "Pictures"], tmp_path / "Inbox")
    assert cmds[0] == ["icacls", str(tmp_path / "Pictures"), "/grant", "NuvoraSvc:(OI)(CI)RX", "/Q"]
    assert cmds[1][3] == "NuvoraSvc:(OI)(CI)M"  # write only to the inbox
    assert winacl.remove_command(tmp_path, "NuvoraSvc")[2] == "/remove:g"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows ACLs")
def test_acl_apply_on_temp_folder(tmp_path):
    import getpass
    target = tmp_path / "share"
    target.mkdir()
    results = winacl.apply([winacl.grant_command(target, getpass.getuser(), winacl.READ)])
    assert results[0][1] == 0, results
    assert winacl.has_grant(target, getpass.getuser())


def test_doctor_runs(env: Env, monkeypatch):
    monkeypatch.setattr(doctor, "_tailscale", lambda: None)
    conn = db.connect(env.settings.db_path)
    checks = doctor.run(env.settings, conn)
    conn.close()
    titles = {c.title: c.status for c in checks}
    assert titles["Listens only on 127.0.0.1"] == doctor.OK
    assert titles["alice: password only"] == doctor.WARN
    assert titles["NUVORA_COOKIE_SECURE=false"] == doctor.WARN


def test_doctor_flags_funnel(env: Env, monkeypatch):
    monkeypatch.setattr(doctor, "_tailscale", lambda: "tailscale")
    monkeypatch.setattr(doctor, "_run", lambda cmd, timeout=15: (
        0, '{"AllowFunnel": {"laptop.ts.net:443": true}}'))
    checks = doctor.check_network(env.settings)
    assert any(c.status == doctor.FAIL and "Funnel" in c.title for c in checks)


def test_load_settings_reads_data_dir_env_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("NUVORA_PORT=1111\nNUVORA_PUBLIC_URL=https://dev\n")
    data = tmp_path / "data"
    data.mkdir()
    (data / "nuvora.env").write_text("NUVORA_PORT=2222\nNUVORA_SERVICE_ACCOUNT=NuvoraSvc\n")
    s = load_settings(data)
    assert s.data_dir == data and s.port == 2222  # nuvora.env wins over ./.env
    assert s.public_url == "https://dev" and s.service_account == "NuvoraSvc"
    monkeypatch.setenv("NUVORA_DATA_DIR", str(data))
    assert load_settings().port == 2222


def test_upgrade_from_phase2_database(tmp_path):
    path = tmp_path / "old.db"
    conn = db.connect(path)
    conn.execute("CREATE TABLE schema_version (version INTEGER NOT NULL)")
    for version, sql in enumerate(db.MIGRATIONS[:2], start=1):
        conn.executescript(f"BEGIN;{sql};DELETE FROM schema_version;"
                           f"INSERT INTO schema_version VALUES ({version});COMMIT;")
    conn.execute("INSERT INTO users (username, password_hash, role, created_at)"
                 " VALUES ('old', 'x', 'owner', 0)")
    conn.commit()
    conn.close()
    db.init_db(path)
    conn = db.connect(path)
    assert conn.execute("SELECT version FROM schema_version").fetchone()[0] == len(db.MIGRATIONS)
    row = conn.execute("SELECT totp_secret, alerts_seen_id FROM users").fetchone()
    assert row["totp_secret"] is None and row["alerts_seen_id"] == 0
    conn.close()


def test_settings_defaults_are_strict():
    s = Settings(_env_file=None)
    assert s.reauth_minutes <= 10 and s.pairing_minutes <= 15
    assert s.upload_av_scan and s.cookie_secure and s.host == "127.0.0.1"
