"""Mac audit (milestone 4, read-only): what an installed agent app can do and what could change it.

Covers OS permission grants (TCC), settings any local program can rewrite, code-signing weaknesses that
let other programs load code into the app, and launch agents that start it. Nothing here writes.
"""

import plistlib
from contextlib import closing
import re
import sqlite3
import subprocess
from pathlib import Path

TCC_SERVICES = {  # the grants worth reporting
    "kTCCServiceScreenCapture": "Screen Recording",
    "kTCCServiceAccessibility": "Accessibility",
    "kTCCServiceSystemPolicyAllFiles": "Full Disk Access",
    "kTCCServiceListenEvent": "Input Monitoring",
    "kTCCServiceMicrophone": "Microphone",
    "kTCCServiceCamera": "Camera",
    "kTCCServiceAppleEvents": "Apple Events (controlling other apps)",
}
RISKY_KEY = re.compile(r"debug|dev|url|endpoint|server|allow|disable|insecure|flag", re.I)
CODESIGN_FLAGS = {
    "com.apple.security.cs.disable-library-validation":
        ("disable_library_validation", "loads libraries not signed by its developer, so another program can inject code"),
    "com.apple.security.cs.allow-dyld-environment-variables":
        ("allow_dyld_environment", "honours DYLD_* variables, so whoever starts it can inject code"),
}
RUNTIME = 0x10000  # hardened-runtime bit in codesign's CodeDirectory flags


def tcc_grants(db, bundle_id):
    """[(service, target or None)] allowed for bundle_id in one TCC.db. Raises sqlite3.Error if unreadable.

    All TCC schema knowledge lives here. macOS 11+ stores auth_value (2 allowed, 3 limited); older
    versions an `allowed` column. Checked against the schema of macOS 14 and 15; re-check on new releases.
    """
    with closing(sqlite3.connect(Path(db).resolve().as_uri() + "?mode=ro", uri=True)) as c:
        cols = {row[1] for row in c.execute("PRAGMA table_info(access)")}
        allowed = "auth_value IN (2, 3)" if "auth_value" in cols else "allowed = 1"
        target = "indirect_object_identifier" if "indirect_object_identifier" in cols else "NULL"
        rows = c.execute(f"SELECT service, {target} FROM access WHERE client = ? AND {allowed}", (bundle_id,))
        return [(service, None if t in (None, "UNUSED") else t) for service, t in rows]


def audit(app, *, root="/", home=None, run=subprocess.run):
    """Findings for the .app at path `app`. With a fake `root`, paths resolve inside it and home is <root>/home."""
    root = Path(root)
    home = Path(home) if home else Path.home() if root == Path("/") else root / "home"
    bundle = root / Path(app).relative_to(Path(app).anchor) if Path(app).is_absolute() else Path(app)
    info = plistlib.loads((bundle / "Contents/Info.plist").read_bytes())  # FileNotFoundError: no such app
    bid, name = info["CFBundleIdentifier"], info.get("CFBundleName", bundle.stem)
    findings = []

    # Permissions granted in the system and user TCC databases.
    for db in (root / "Library/Application Support/com.apple.TCC/TCC.db",
               home / "Library/Application Support/com.apple.TCC/TCC.db"):
        if not db.exists():
            continue
        try:
            grants = tcc_grants(db, bid)
        except sqlite3.Error as e:
            findings.append(finding("tcc_unreadable", "low", {"path": str(db)},
                                    f"Couldn't read {db} ({e}). The terminal running agentxray needs Full Disk Access "
                                    "(System Settings > Privacy & Security > Full Disk Access) to check permissions."))
            continue
        for service, target in grants:
            if service in TCC_SERVICES:
                what = TCC_SERVICES[service] + (f": {target}" if target else "")
                findings.append(finding("tcc_grant", "medium", {"path": str(db), "service": service},
                                        f"{name} is allowed {what}."))

    # Code signing: entitlements on stdout, CodeDirectory flags on stderr.
    entitlements = None
    try:
        out = run(["codesign", "-d", "--entitlements", "-", "--xml", str(bundle)], capture_output=True, timeout=60)
        if out.returncode:  # e.g. "code object is not signed at all"
            raise subprocess.SubprocessError(out.stderr.decode(errors="replace").strip())
        start = min((i for i in (out.stdout.find(b"<?xml"), out.stdout.find(b"<plist")) if i >= 0), default=-1)
        entitlements = plistlib.loads(out.stdout[start:]) if start >= 0 else {}
        for key, (technique, why) in CODESIGN_FLAGS.items():
            if entitlements.get(key):
                findings.append(finding(technique, "high", {"path": str(bundle), "entitlement": key}, f"{name} {why}."))
        flags = re.search(rb"flags=0x([0-9a-f]+)", out.stderr)
        if not (flags and int(flags[1], 16) & RUNTIME):
            findings.append(finding("no_hardened_runtime", "medium", {"path": str(bundle)},
                                    f"{name} isn't built with the hardened runtime, so other programs can attach to it "
                                    "or inject code."))
    except (OSError, subprocess.SubprocessError, plistlib.InvalidFileException) as e:
        findings.append(finding("codesign_not_checked", "low", {"path": str(bundle)}, f"Code signing not checked: {e}"))

    # Settings any program running as the user can change, unless the app is sandboxed.
    sandboxed = bool(entitlements.get("com.apple.security.app-sandbox")) if entitlements is not None \
        else (home / "Library/Containers" / bid).is_dir()
    prefs = home / "Library/Preferences" / f"{bid}.plist"
    paths = [p for p in (prefs, home / "Library/Application Support" / bid, home / "Library/Application Support" / name)
             if p.exists()]
    if paths and not sandboxed:
        try:
            keys = list(plistlib.loads(prefs.read_bytes())) if prefs.exists() else []
        except plistlib.InvalidFileException:
            keys = []
        keys.sort(key=lambda k: not RISKY_KEY.search(k))  # stable: risky names first, others in file order
        findings.append(finding("writable_settings", "medium", {"paths": [str(p) for p in paths]},
                                f"{name} isn't sandboxed: any program running as you can change these without admin "
                                f"rights. Preference keys: {', '.join(keys) or 'none'}.", keys=keys))

    # Launch agents that start the app.
    for plist in sorted((home / "Library/LaunchAgents").glob("*.plist")):
        try:
            job = plistlib.loads(plist.read_bytes())
        except (plistlib.InvalidFileException, ValueError):
            continue
        program = str(job.get("Program") or (job.get("ProgramArguments") or [""])[0] or job.get("BundleProgram", ""))
        if str(app) in program or str(bundle) in program or str(job.get("Label", "")).startswith(bid):
            findings.append(finding("launch_agent", "low", {"path": str(plist)},
                                    f"{plist.name} starts {program or job.get('Label')}"
                                    + (" at login" if job.get("RunAtLoad") else "") + "."))
    return findings


def finding(technique, severity, location, excerpt, **extra):
    return {"id": f"mac.{technique}", "severity": severity, "technique": technique, "location": location,
            "excerpt": excerpt, "decoded": None, "atr": [], **extra}
