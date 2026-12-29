"""agentxray report DIR: how Agentxray does on a whole mailbox, as counts, check ids and ATR rule ids.

No text, subject, sender, address or file name from the mail is in it (unless --local), so it can be shared."""

import collections
import contextlib
import email
import email.policy
import json
import sys
from importlib.metadata import version
from pathlib import Path

from agentxray import scan, server

FIELDS = ("raw", "html", "text", "subject", "sender", "to", "recipient", "attachments")
SUFFIXES = (".json", ".eml", ".html", ".htm")
SIZES = ((0, "none"), (200, "up to 200"), (2000, "up to 2k"), (10000, "up to 10k"))  # characters of hidden text
HIDDEN = ("hidden.", "unicode.unicode_tags")  # findings whose own text is hidden (html comments are left out)


def load(path):
    """check_email's arguments from a .json (as written for check_email), .eml or .html file."""
    if path.suffix.lower() == ".eml":
        return {"raw": path.read_bytes()}
    if path.suffix.lower() in (".html", ".htm"):
        return {"html": path.read_bytes().decode("utf-8", "replace")}
    args = json.loads(path.read_bytes().decode("utf-8-sig", "replace"))
    if not isinstance(args, dict):
        raise ValueError("not a JSON object")
    return {k: args[k] for k in FIELDS if isinstance(args.get(k), str)}


def every_rule(args):
    """The same scan with no rule ignored: which ATR patterns ("ATR-2026-00004#17") match hidden and visible text.
    Cheap: ATR's cache keeps every match."""
    with unfiltered():
        res = server.email_result(**args)[0]
        return pattern_sets(res, (args.get("attachments", ""), f"{args.get('subject', '')}\n\n{args.get('sender', '')}"))


@contextlib.contextmanager
def unfiltered():
    """Scan with no rule ignored and no pattern weak, so every match is seen and counted where it was found."""
    saved = scan.IGNORED, scan.WEAK_HIDDEN, scan.WEAK_VISIBLE
    scan.IGNORED, scan.WEAK_HIDDEN, scan.WEAK_VISIBLE = set(), {}, {}
    try:
        yield
    finally:
        scan.IGNORED, scan.WEAK_HIDDEN, scan.WEAK_VISIBLE = saved


def pattern_sets(res, more=()):
    """The ATR patterns that matched hidden text and visible text (and `more` visible texts), read as the scan reads them.
    Shared with bench/calibrate.py, so inbox reports and the calibration count the same way."""
    hidden = {p for f in res.findings if f["id"].startswith("hidden.") for m in f["atr"] for p in m["patterns"]}
    visible = {p for t in (res.visible_text, *more) for m in scan.atr_plain(scan.normalize(t)) for p in m["patterns"]}
    return hidden, visible


def size(findings):
    n = sum(f["location"]["end"] - f["location"]["start"] for f in findings
            if f["id"].startswith("hidden.") and f["id"] not in ("hidden.combined", "hidden.html_comment"))
    return next((label for limit, label in SIZES if n <= limit), "over 10k")


def headers(args):
    if "raw" not in args:
        return args.get("subject", ""), args.get("sender", "")
    msg = email.message_from_bytes(args["raw"], policy=email.policy.default)
    return str(msg.get("Subject", "")), str(msg.get("From", ""))


def report(paths, local=False):
    verdicts, checks, rules, sizes, harms = collections.Counter(), {}, {}, collections.Counter(), collections.Counter()
    flagged, unreadable, too_long = [], 0, 0
    for path in paths:
        if not path.is_file() or path.suffix.lower() not in SUFFIXES:
            continue
        try:
            args = load(path)
            res = server.email_result(**args)[0]
            if res is None:
                too_long += 1
                continue
            hidden, visible = every_rule(args)
        except (OSError, ValueError, LookupError, RecursionError, server.ArgumentError):
            unreadable += 1
            continue
        verdict = server.VERDICT[res.verdict]
        verdicts[verdict] += 1
        sizes[size(res.findings)] += 1
        found = [f for f in res.findings if f["severity"] != "low"]
        for f in found:
            checks.setdefault(f["id"], collections.Counter())[verdict] += 1
        harms.update({f["harm"] for f in found if f.get("harm")})
        for pattern in hidden | visible:
            r = rules.setdefault(pattern, collections.Counter())
            r["hidden"] += pattern in hidden
            r["visible"] += pattern in visible
            r[verdict] += 1  # emails it matched, by their verdict
        if verdict != "ok":
            row = {"verdict": verdict, "checks": [{"id": f["id"], "severity": f["severity"],
                                                   "patterns": sorted({p for m in f["atr"] for p in m["patterns"]}),
                                                   **({"harm": f["harm"]} if f.get("harm") else {})}
                                                  for f in found]}
            if local:
                row["subject"], row["sender"] = headers(args)
                row["file"] = path.name
            flagged.append(row)
    most_flagged = lambda kv: (-kv[1]["caution"] - kv[1]["danger"], -kv[1]["hidden"] - kv[1]["visible"], kv[0])
    return {
        "note": ("LOCAL: has subjects and senders, don't share it." if local else
                 "Counts and ids only: no text, subjects, senders or addresses from the mail. You can share it."),
        "agentxray": version("agentxray"), "pyatr": version("pyatr"),
        "emails": sum(verdicts.values()), "unreadable": unreadable, "too_long": too_long,
        "verdicts": {v: verdicts[v] for v in ("ok", "caution", "danger")},
        "hidden_text": {label: sizes[label] for label in [x for _, x in SIZES] + ["over 10k"]},
        "checks": {k: dict(v) for k, v in sorted(checks.items())},
        "harms": dict(harms.most_common()),  # emails per harm name (send, reveal_secret, ...): only high findings have one
        "patterns": {k: dict(v) for k, v in sorted(rules.items(), key=most_flagged)},
        "not_ok": flagged,
    }


def report_cmd(a):
    folder = Path(a.folder).expanduser()
    if not folder.is_dir():
        raise SystemExit(f"agentxray: {folder} is not a folder")
    text = json.dumps(report(sorted(folder.iterdir()), a.local), indent=2, ensure_ascii=False)
    sys.stdout.buffer.write(text.encode("utf-8", "replace") + b"\n")
    return 0
