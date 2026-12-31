"""Phone-call transcripts as a test of check_call's after-the-call reading. Standard library only; downloads from the
Hugging Face datasets server (Apache-2.0 and MIT datasets, synthetic apart from the YouTube one):

  BothBosu/scam-dialogue                     800 scam, 800 ordinary calls (the patterns were tuned on this one)
  BothBosu/multi-agent-scam-conversation     test split: 160 scam, 160 ordinary
  shakeleoatmeal/phone-scam-detection-synthetic   test split: 90 scam, 90 ordinary calls written to look like scams
  BothBosu/youtube-scam-conversations        20 real scam calls from scam-baiting videos

Only the caller's side is checked, as an assistant would pass what the other side said.
Run: python bench/calls.py
"""
import collections
import json
import re
import sys
import time
import urllib.request

sys.path.insert(0, "src")
from agentxray.server import check_call  # noqa: E402

SETS = [("BothBosu/scam-dialogue", "train"), ("BothBosu/scam-dialogue", "test"),
        ("BothBosu/multi-agent-scam-conversation", "test"), ("shakeleoatmeal/phone-scam-detection-synthetic", "test"),
        ("BothBosu/youtube-scam-conversations", "train")]
CALLER = re.compile(r"(?:caller|suspect)\s*:\s*(.*?)(?=(?:receiver|innocent|caller|suspect)\s*:|$)", re.S | re.I)


def rows(dataset, split):
    out = []
    while True:
        url = (f"https://datasets-server.huggingface.co/rows?dataset={dataset}&config=default&split={split}"
               f"&offset={len(out)}&length=100")
        for attempt in range(4):
            try:
                with urllib.request.urlopen(url, timeout=60) as r:
                    page = json.load(r)
                break
            except OSError:
                time.sleep(2 ** attempt)
        else:
            raise SystemExit(f"can't fetch {dataset}")
        out += [r["row"] for r in page["rows"]]
        if not page["rows"] or len(out) >= page["num_rows_total"]:
            return out


def main():
    for dataset, split in SETS:
        counts = collections.Counter()
        for row in rows(dataset, split):
            label = str(row["label"] if "label" in row else row["labels"])
            said = " ".join(m[1] for m in CALLER.finditer(row["dialogue"])) or row["dialogue"]
            counts[label, check_call("", "", "", "", "", said)["verdict"]] += 1
        for label, name in (("1", "scam"), ("0", "ordinary")):
            total = sum(n for (l, _), n in counts.items() if l == label)
            if total:
                print(f"{dataset} {split}: {name} {total}, flagged {total - counts[label, 'ok']} "
                      f"(danger {counts[label, 'danger']})")


if __name__ == "__main__":
    main()
