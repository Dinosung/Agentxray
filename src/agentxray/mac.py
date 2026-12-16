"""Mac audit (milestone 4, read-only): what an installed agent app can do and what could change it.

Covers OS permission grants (TCC), settings any local program can rewrite, code-signing weaknesses that
let other programs load code into the app, and launch agents that start it. Nothing here writes.
Written from Apple's documentation and known TCC layouts; not yet run on a real Mac.
"""

import plistlib
import re
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path
from xml.parsers.expat import ExpatError

TCC_SERVICES = {  # the grants worth reporting
    "kTCCServiceScreenCapture": "Screen Recording",
    "kTCCServiceAccessibility": "Accessibility",
    "kTCCServicePostEvent": "sending keyboard and mouse events",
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
PLIST_ERRORS = (OSError, ValueError, ExpatError, plistlib.InvalidFileException)


def tcc_grants(db, bundle_id, app_path=None, *, frozen=False):
    """[(service, target or None)] allowed in one TCC.db for bundle_id, or for binaries inside app_path.

    TCC schema knowledge lives here and in TCC_SERVICES. macOS 11+ stores auth_value (2 allowed,
    3 limited); older versions an `allowed` column. client_type 0 is a bundle id, 1 a path. With
    frozen (a copy under --root), SQLite is told the file can't change, so it writes no -wal/-shm files.
    Raises sqlite3.Error if the file can't be read or isn't laid out as expected.
    """
    uri = Path(db).resolve().as_uri() + "?mode=ro" + ("&immutable=1" if frozen else "")
    with closing(sqlite3.connect(uri, uri=True)) as c:
        cols = {row[1] for row in c.execute("PRAGMA table_info(access)")}
        if not {"service", "client"} <= cols:
            raise sqlite3.DatabaseError("no access table with service and client columns")
        allowed = "auth_value IN (2, 3)" if "auth_value" in cols else "allowed = 1"
        target = "indirect_object_identifier" if "indirect_object_identifier" in cols else "NULL"
        services = ", ".join("?" * len(TCC_SERVICES))
        rows = c.execute(f"SELECT service, {target} FROM access WHERE (client = ? OR client LIKE ? ESCAPE '\\') "
                         f"AND {allowed} AND service IN ({services})",
                         (bundle_id, _like_prefix(app_path), *TCC_SERVICES))
        return [(service, None if t in (None, "UNUSED") else t) for service, t in rows]


def audit(app, *, root="/", home=None, run=subprocess.run):
    """Findings for the .app at absolute path `app`. With a fake `root` (a mounted copy of a Mac), `app` and
    `home` are paths on that Mac and resolve inside root; home defaults to <root>/home there."""
    root = Path(root)
    live = root == Path("/")
    inside = (lambda p: Path(p)) if live else (lambda p: root.joinpath(*Path(p).parts[1:]))
    home = inside(home) if home else Path.home() if live else root / "home"
    bundle = inside(app)
    info = plistlib.loads((bundle / "Contents/Info.plist").read_bytes())  # OSError: no such app
    if not isinstance(info, dict) or "CFBundleIdentifier" not in info:
        raise ValueError(f"{bundle} has no CFBundleIdentifier in Contents/Info.plist")
    bid, name = info["CFBundleIdentifier"], info.get("CFBundleName", bundle.stem)
    findings = []

    # Permissions granted in the system and user TCC databases.
    for db in (root / "Library/Application Support/com.apple.TCC/TCC.db",
               home / "Library/Application Support/com.apple.TCC/TCC.db"):
        try:
            db.stat()
            grants = tcc_grants(db, bid, app, frozen=not live)
        except FileNotFoundError:
            continue
        except (OSError, sqlite3.OperationalError) as e:
            if isinstance(e, sqlite3.OperationalError) and "no such" in str(e):  # schema drift, not permissions
                findings.append(_tcc_layout(db, e))
            else:
                findings.append(finding("tcc_unreadable", "low", {"path": str(db)},
                                        f"Couldn't read {db} ({e}). The terminal running agentxray needs Full Disk "
                                        "Access (System Settings > Privacy & Security > Full Disk Access) to check "
                                        "permissions."))
            continue
        except sqlite3.Error as e:
            findings.append(_tcc_layout(db, e))
            continue
        for service, target in grants:
            what = TCC_SERVICES[service] + (f": {target}" if target else "")
            findings.append(finding("tcc_grant", "medium", {"path": str(db), "service": service},
                                    f"{name} is allowed {what}."))

    # Code signing: entitlements on stdout; with -v, the CodeDirectory flags on stderr (for this Mac's CPU slice).
    entitlements = None
    try:
        out = run(["codesign", "-dv", "--entitlements", "-", "--xml", str(bundle)], capture_output=True, timeout=60)
        err = out.stderr.decode(errors="replace")
        if out.returncode and "not signed" in err:
            entitlements = {}
            findings.append(finding("unsigned", "high", {"path": str(bundle)},
                                    f"{name} isn't code-signed, so any program can change it or inject code."))
        elif out.returncode:
            raise subprocess.SubprocessError(err.strip())
        else:
            entitlements = plistlib.loads(out.stdout) if out.stdout.strip() else {}
            for key, (technique, why) in CODESIGN_FLAGS.items():
                if entitlements.get(key):
                    findings.append(finding(technique, "high", {"path": str(bundle), "entitlement": key},
                                            f"{name} {why}."))
            flags = [int(f, 16) for f in re.findall(r"flags=0x([0-9a-f]+)", err)]
            if not flags or not all(f & RUNTIME for f in flags):
                findings.append(finding("no_hardened_runtime", "medium", {"path": str(bundle)},
                                        f"{name} isn't built with the hardened runtime, so other programs can attach "
                                        "to it or inject code."))
    except (*PLIST_ERRORS, subprocess.SubprocessError) as e:
        entitlements = None
        findings.append(finding("codesign_not_checked", "low", {"path": str(bundle)}, f"Code signing not checked: {e}"))

    # Settings any program running as the user can change, unless the app is sandboxed.
    if entitlements is not None:
        sandboxed = bool(entitlements.get("com.apple.security.app-sandbox"))
    else:  # no codesign: a container suggests a sandbox (it may be left over from an older version)
        sandboxed = (home / "Library/Containers" / bid).is_dir()
    prefs = home / "Library/Preferences" / f"{bid}.plist"
    paths = [p for p in (prefs, home / "Library/Application Support" / bid, home / "Library/Application Support" / name)
             if p.exists()]
    if paths and not sandboxed:
        keys = list(_plist(prefs) or {})
        keys.sort(key=lambda k: not RISKY_KEY.search(k))  # stable: risky names first, others in file order
        findings.append(finding("writable_settings", "medium", {"paths": [str(p) for p in paths]},
                                f"{name} isn't sandboxed: any program running as you can change these without admin "
                                f"rights. Preference keys: {', '.join(keys) or 'none'}.", keys=keys))

    # Launch agents that start the app: its path or bundle id anywhere in the command, or a label under its id.
    names = {str(app), str(bundle), str(bundle.resolve())}
    for plist in sorted((home / "Library/LaunchAgents").glob("*.plist")):
        job = _plist(plist)
        if not job:
            continue
        args = [str(a) for a in [job.get("Program"), job.get("BundleProgram"), *(job.get("ProgramArguments") or [])] if a]
        label = str(job.get("Label", ""))
        if label == bid or label.startswith(bid + ".") or bid in args or any(n in a for a in args for n in names):
            findings.append(finding("launch_agent", "low", {"path": str(plist)},
                                    f"{plist.name} runs {' '.join(args) or label}"
                                    + (" at login" if job.get("RunAtLoad") else "") + "."))
    return findings


def finding(technique, severity, location, excerpt, **extra):
    return {"id": f"mac.{technique}", "severity": severity, "technique": technique, "location": location,
            "excerpt": excerpt, "decoded": None, "atr": [], **extra}


def _plist(path):
    """A plist's top-level dict, or None if missing, unreadable or malformed."""
    try:
        data = plistlib.loads(Path(path).read_bytes())
    except PLIST_ERRORS:
        return None
    return data if isinstance(data, dict) else None


def _like_prefix(app_path):
    if not app_path:
        return ""  # matches nothing: LIKE '' needs an empty client
    return re.sub(r"([\\%_])", r"\\\1", str(app_path).rstrip("/")) + "/%"


def _tcc_layout(db, e):
    return finding("tcc_unrecognized", "low", {"path": str(db)},
                   f"{db} isn't laid out as agentxray expects ({e}); it may need updating for this macOS version.")
