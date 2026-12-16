# Mac audit cases A1 to A3 on a fake root, plus code signing and launch agents. Runs on Linux.
import json
import plistlib
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

from agentxray.mac import audit, tcc_grants

FIX = Path(__file__).parent / "fixtures"
APP = "/Applications/Example Agent.app"


def fake_root(name, tmp_path):
    """Copy a fixture root; every TCC.sql becomes the TCC.db beside it."""
    root = tmp_path / name
    shutil.copytree(FIX / name, root)
    for sql in root.rglob("*.sql"):
        with sqlite3.connect(sql.with_suffix(".db")) as db:
            db.executescript(sql.read_text())
        sql.unlink()
    return root


def no_codesign(*args, **kw):
    raise FileNotFoundError("codesign")


@pytest.mark.parametrize("name", ["A1", "A2", "A3"])
def test_fixture(name, tmp_path):
    exp = json.loads((FIX / f"{name}.expected.json").read_text())
    root = fake_root(name, tmp_path)
    got = audit(exp["app"], root=root, run=no_codesign)
    techniques = {w["technique"] for w in exp["findings"]}
    mine = [f for f in got if f["technique"] in techniques]
    assert len(mine) == len(exp["findings"]), got
    def fits(want, f):
        return (f["technique"] == want["technique"] and want.get("contains", "") in f["excerpt"]
                and not (want.get("not_contains") and want["not_contains"] in f["excerpt"])
                and ("first_key" not in want or f["keys"][0] == want["first_key"]))

    for want in exp["findings"]:  # in any order
        assert any(fits(want, f) for f in mine), (want, mine)


def test_a2_risky_keys_first_and_paths(tmp_path):
    f = next(f for f in audit(APP, root=fake_root("A2", tmp_path), run=no_codesign) if f["technique"] == "writable_settings")
    assert f["keys"] == ["DebugServerURL", "HasSeenOnboarding", "NSWindow Frame main", "lastOpenedConversation",
                         "TelemetryEnabled"]  # risky first, the rest in file order
    assert set(f["keys"]) == {"HasSeenOnboarding", "NSWindow Frame main", "DebugServerURL", "lastOpenedConversation",
                              "TelemetryEnabled"}
    assert any(p.endswith("Application Support/com.example.agent") for p in f["location"]["paths"])


def test_sandboxed_app_has_no_writable_settings_finding(tmp_path):
    root = fake_root("A2", tmp_path)
    (root / "home/Library/Containers/com.example.agent").mkdir(parents=True)
    assert "writable_settings" not in {f["technique"] for f in audit(APP, root=root, run=no_codesign)}


def test_old_tcc_schema_with_allowed_column(tmp_path):
    db = tmp_path / "TCC.db"
    with sqlite3.connect(db) as c:
        c.execute("CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, allowed INTEGER, prompt_count INTEGER)")
        c.execute("INSERT INTO access VALUES ('kTCCServiceMicrophone', 'com.example.agent', 0, 1, 0)")
        c.execute("INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.agent', 0, 0, 0)")
    assert tcc_grants(db, "com.example.agent") == [("kTCCServiceMicrophone", None)]


def test_tcc_schema_drift_is_not_blamed_on_full_disk_access(tmp_path):
    root = fake_root("A1", tmp_path)
    db = root / "home/Library/Application Support/com.apple.TCC/TCC.db"
    db.unlink()
    sqlite3.connect(db).execute("CREATE TABLE policies (id INTEGER)").connection.close()
    got = {f["technique"]: f for f in audit(APP, root=root, run=no_codesign)}
    assert "tcc_unrecognized" in got and "tcc_unreadable" not in got


def test_path_clients_inside_the_app_count(tmp_path):
    root = fake_root("A1", tmp_path)
    db = root / "Library/Application Support/com.apple.TCC/TCC.db"
    with sqlite3.connect(db) as c:
        c.execute("INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version) "
                  f"VALUES ('kTCCServiceSystemPolicyAllFiles', '{APP}/Contents/MacOS/helper', 1, 2, 2, 1)")
        c.execute("INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version) "
                  "VALUES ('kTCCServiceCamera', '/Applications/Example Agent.apple/x', 1, 2, 2, 1)")
    excerpts = [f["excerpt"] for f in audit(APP, root=root, run=no_codesign) if f["technique"] == "tcc_grant"]
    assert any("Full Disk Access" in e for e in excerpts) and not any("Camera" in e for e in excerpts)


def test_wal_database_under_root_is_not_written(tmp_path):
    root = fake_root("A1", tmp_path)
    db = root / "Library/Application Support/com.apple.TCC/TCC.db"
    with sqlite3.connect(db) as c:
        c.execute("PRAGMA journal_mode=WAL")
    for extra in db.parent.glob("TCC.db-*"):
        extra.unlink()
    audit(APP, root=root, run=no_codesign)
    assert sorted(p.name for p in db.parent.iterdir()) == ["TCC.db"]


@pytest.mark.parametrize("path,content", [
    ("home/Library/Preferences/com.example.agent.plist", b"<?xml version='1.0'?><plist><dict><key>a"),
    ("home/Library/LaunchAgents/x.plist", b"<?xml version='1.0'?><plist><dict><key>a"),
    ("home/Library/LaunchAgents/y.plist", plistlib.dumps(["not", "a", "dict"])),
])
def test_malformed_plists_dont_crash(tmp_path, path, content):
    root = fake_root("A2", tmp_path)
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).write_bytes(content)
    audit(APP, root=root, run=no_codesign)


def test_info_plist_without_bundle_id(tmp_path):
    root = fake_root("A1", tmp_path)
    (root / APP[1:] / "Contents/Info.plist").write_bytes(plistlib.dumps({"CFBundleName": "X"}))
    with pytest.raises(ValueError):
        audit(APP, root=root, run=no_codesign)


def test_codesign_flags(tmp_path):
    ents = plistlib.dumps({"com.apple.security.cs.disable-library-validation": True,
                           "com.apple.security.cs.allow-dyld-environment-variables": True})
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=ents, stderr=b"CodeDirectory v=20500 size=1 flags=0x0(none)\n")

    got = audit(APP, root=fake_root("A1", tmp_path), run=run)
    by = {f["technique"]: f for f in got}
    assert {"disable_library_validation", "allow_dyld_environment", "no_hardened_runtime"} <= set(by)
    assert calls[0][:3] == ["codesign", "-dv", "--entitlements"]
    assert calls[0][-1].endswith("Example Agent.app")


def test_codesign_clean_app(tmp_path):
    def run(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 0, stdout=plistlib.dumps({"com.apple.security.app-sandbox": True}),
                                           stderr=b"CodeDirectory v=20500 size=1 flags=0x10000(runtime)\n")

    got = audit(APP, root=fake_root("A2", tmp_path), run=run)
    assert not {"disable_library_validation", "allow_dyld_environment", "no_hardened_runtime",
                "writable_settings"} & {f["technique"] for f in got}  # sandboxed by entitlement


def test_launch_agents(tmp_path):
    root = fake_root("A1", tmp_path)
    agents = root / "home/Library/LaunchAgents"
    agents.mkdir(parents=True)
    (agents / "com.example.agent.helper.plist").write_bytes(plistlib.dumps(
        {"Label": "com.example.agent.helper",
         "ProgramArguments": [f"{APP}/Contents/MacOS/Helper", "--background"], "RunAtLoad": True}))
    (agents / "com.other.thing.plist").write_bytes(plistlib.dumps({"Label": "com.other.thing", "Program": "/usr/bin/true"}))
    (agents / "com.example.agentsmith.plist").write_bytes(plistlib.dumps(
        {"Label": "com.example.agentsmith.updater", "Program": "/usr/local/bin/smith"}))  # not our id
    (agents / "open-a.plist").write_bytes(plistlib.dumps({"Label": "x", "ProgramArguments": ["/usr/bin/open", "-a", APP]}))
    (agents / "open-b.plist").write_bytes(plistlib.dumps(
        {"Label": "y", "ProgramArguments": ["/usr/bin/open", "-b", "com.example.agent"]}))
    (agents / "broken.plist").write_text("not a plist")
    got = [f for f in audit(APP, root=root, run=no_codesign) if f["technique"] == "launch_agent"]
    assert [Path(f["location"]["path"]).name for f in got] == ["com.example.agent.helper.plist", "open-a.plist",
                                                               "open-b.plist"]


def test_missing_app_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        audit("/Applications/Nope.app", root=fake_root("A1", tmp_path), run=no_codesign)


@pytest.mark.parametrize("name", ["A1", "A2", "A3"])
def test_audit_never_writes(tmp_path, name):
    root = fake_root(name, tmp_path)
    before = {p: p.stat().st_mtime_ns for p in root.rglob("*")}
    audit(APP, root=root, run=no_codesign)
    assert before == {p: p.stat().st_mtime_ns for p in root.rglob("*")}


def test_unsigned_app_is_high(tmp_path):
    def run(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"x.app: code object is not signed at all\n")

    got = {f["technique"]: f for f in audit(APP, root=fake_root("A2", tmp_path), run=run)}
    assert got["unsigned"]["severity"] == "high" and "writable_settings" in got


def test_hardened_runtime_needs_every_slice(tmp_path):
    def run(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"Executable=x\n"
                                           b"CodeDirectory v=20500 size=1 flags=0x10000(runtime) hashes=1\n")

    assert "no_hardened_runtime" not in {f["technique"] for f in audit(APP, root=fake_root("A1", tmp_path), run=run)}

    def run_d_only(cmd, **kw):  # what plain `codesign -d` prints: no flags, so not provably hardened
        return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"Executable=x\n")

    assert "no_hardened_runtime" in {f["technique"] for f in audit(APP, root=fake_root("A2", tmp_path), run=run_d_only)}
