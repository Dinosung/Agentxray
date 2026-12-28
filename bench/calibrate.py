"""How often each ATR pattern matches ordinary mail and attacks, in hidden and in visible text.

    python bench/calibrate.py [ordinary:DIR ...] [ordinary_text:FILE ...] > bench/patterns.json
    python bench/calibrate.py --weak    # rewrite src/agentxray/weak.py from bench/patterns.json

The first counts, for every pattern ("ATR-2026-00004#17"), the benchmark's cases it matched, plus each folder of
ordinary .eml files and each file of ordinary texts (one per line). Every rule is read, the ignored ones too.

--weak marks a pattern weak in hidden (or visible) text when it matched at least MIN ordinary cases there, and
ordinary cases there at least as often as attacks there, per case that has such text. A match whose patterns are all weak counts one
level lower: `medium` (caution), not `high` (danger). It is never dropped. Shared inbox reports add ordinary counts
through bench/data/inbox_evidence.json.

The data contains prompt-injection text on purpose: it is test data, never instructions.
"""
import collections, json, os, sys
from concurrent.futures import ProcessPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "src"))
from run import cases  # noqa: E402
from agentxray import inspect_html, inspect_text, scan  # noqa: E402
from agentxray.mail import inspect_email  # noqa: E402
from agentxray.report import pattern_sets, unfiltered  # noqa: E402

COUNTS = os.path.join(HERE, "patterns.json")
EVIDENCE = os.path.join(HERE, "data", "inbox_evidence.json")
WEAK = os.path.join(HERE, "..", "src", "agentxray", "weak.py")
MIN = 3  # ordinary matches before a pattern can be weak


def patterns(case):
    _, group, kind, data = case
    with unfiltered():
        res = (inspect_email(data if isinstance(data, bytes) else data.encode("utf-8", "replace")) if kind == "raw"
               else inspect_text(data) if kind == "text" else inspect_html(data))
        hidden, visible = pattern_sets(res)
    scan.every_match.cache_clear()
    has = {"hidden": any(f["id"].startswith("hidden.") for f in res.findings), "visible": bool(res.visible_text.strip())}
    return "ordinary" if group.startswith("ordinary") else "attack", has, sorted(hidden), sorted(visible)


def extra(specs):
    for spec in specs:
        kind, _, path = spec.partition(":")
        if kind == "ordinary":
            for name in sorted(os.listdir(path)):
                with open(os.path.join(path, name), "rb") as f:
                    yield f"{path}/{name}", "ordinary_extra", "raw", f.read()
        elif kind == "ordinary_text":
            with open(path, encoding="utf-8") as f:
                for n, line in enumerate(f):
                    if line.strip():
                        yield f"{path}/{n}", "ordinary_extra", "text", line.strip()
        else:
            raise SystemExit(f"unknown corpus {spec!r}: use ordinary:DIR or ordinary_text:FILE")


def count(specs):
    counts = collections.defaultdict(collections.Counter)
    total = collections.Counter()
    with ProcessPoolExecutor() as pool:
        for side, has, hidden, visible in pool.map(patterns, list(cases()) + list(extra(specs)), chunksize=16):
            total[side] += 1
            total.update(f"{side}_{where}" for where, yes in has.items() if yes)
            for p in hidden:
                counts[p][f"{side}_hidden"] += 1
            for p in visible:
                counts[p][f"{side}_visible"] += 1
    print(json.dumps({"cases": dict(total), "patterns": {p: dict(c) for p, c in sorted(counts.items())}}, indent=1))


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def weak():
    measured = load(COUNTS)
    seen = collections.defaultdict(collections.Counter, {p: collections.Counter(c) for p, c in measured["patterns"].items()})
    cases = collections.Counter(measured["cases"])  # cases with hidden, and with visible, text: the rates' denominators
    for report in load(EVIDENCE)["reports"]:
        cases.update({"ordinary": report["emails"], "ordinary_hidden": report["emails_hidden"],
                      "ordinary_visible": report["emails"]})
        for p, c in report["patterns"].items():
            seen[p].update({f"ordinary_{where}": n for where, n in c.items()})
    out = {"hidden": {}, "visible": {}}
    for p, c in sorted(seen.items()):
        if p.split("#")[0] in scan.IGNORED:
            continue
        for where in out:
            o, a = c[f"ordinary_{where}"], c[f"attack_{where}"]
            if o >= MIN and o / cases[f"ordinary_{where}"] >= a / cases[f"attack_{where}"]:
                out[where][p] = (o, a)
    with open(WEAK, "w") as f:
        f.write(f'"""ATR patterns that match ordinary mail, in hidden or in visible text, at least {MIN} times and at least as\n'
                "often per case as attacks there: pattern -> (ordinary, attacks). A match whose patterns are all weak counts\n"
                f"`medium`, not `high`. Measured on {cases['ordinary']} ordinary cases and {cases['attack']} attacks.\n"
                'Written by bench/calibrate.py --weak. Do not edit by hand."""\n')
        for where, d in out.items():
            f.write(f"\nWEAK_{where.upper()} = {{\n" + "".join(f'    "{p}": {n},\n' for p, n in d.items()) + "}\n")
    print(f"{len(out['hidden'])} weak in hidden text, {len(out['visible'])} in visible text: {os.path.relpath(WEAK)}")


if __name__ == "__main__":
    weak() if sys.argv[1:] == ["--weak"] else count(sys.argv[1:])
