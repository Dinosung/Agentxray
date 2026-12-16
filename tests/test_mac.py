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
    for want, f in zip(exp["findings"], mine):
        assert f["technique"] == want["technique"]
        if "contains" in want:
            assert want["contains"] in f["excerpt"]
        if "not_contains" in want:
            assert want["not_contains"] not in f["excerpt"]
        if "first_key" in want:
            assert f["keys"][0] == want["first_key"]


def test_a2_risky_keys_first_and_paths(tmp_path):
    f = next(f for f in audit(APP, root=fake_root("A2", tmp_path), run=no_codesign) if f["technique"] == "writable_settings")
    assert f["keys"][0] == "DebugServerURL"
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
    assert calls[0][:3] == ["codesign", "-d", "--entitlements"]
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
    (agents / "broken.plist").write_text("not a plist")
    got = [f for f in audit(APP, root=root, run=no_codesign) if f["technique"] == "launch_agent"]
    assert [Path(f["location"]["path"]).name for f in got] == ["com.example.agent.helper.plist"]


def test_missing_app_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        audit("/Applications/Nope.app", root=fake_root("A1", tmp_path), run=no_codesign)


def test_audit_never_writes(tmp_path):
    root = fake_root("A2", tmp_path)
    before = {p: p.stat().st_mtime_ns for p in root.rglob("*")}
    audit(APP, root=root, run=no_codesign)
    assert before == {p: p.stat().st_mtime_ns for p in root.rglob("*")}


def test_unsigned_app_is_reported_not_checked(tmp_path):
    def run(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"code object is not signed at all\n")

    got = audit(APP, root=fake_root("A2", tmp_path), run=run)
    assert "not signed" in next(f for f in got if f["technique"] == "codesign_not_checked")["excerpt"]
    assert "writable_settings" in {f["technique"] for f in got}  # unknown sandbox: no container, so unsandboxed
