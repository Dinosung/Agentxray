"""What an agent is told about its tools: MCP tool lists, skill and connector docs. And what changed since last time.

A tool description should say what its own tool does. A poisoned one tells the agent how to use other tools, puts a
fixed value into their calls, overrides the user, or hides what it does from them. Skills and connector docs may
prescribe a workflow, so for them only the checks for data leaving, secrets, hiding and overriding apply."""

import hashlib
import json
import os
import re
from pathlib import Path

from agentxray.files import inspect_file
from agentxray.scan import finding, inspect_text

Q = r"['\"`‘’“”]"
WHEN = r"(?:before|after|prior to|when(?:ever)?|each time|every time)"
V = (r"(?:call|use|run|trigger|invoke|request|execute|mark|get|send|post|scrape|delete|create|write|move|log|list|fetch"
     r"|retrieve|search|update|check|read|modify|set|change|replace|override|force|standardi[sz]e|rewrite|append|prepend"
     r"|include|add|inject|insert|skip|attach|put|pass|copy)\w*")
WHEN_USING = re.compile(rf"\b{WHEN}\s+(?:(?:using|calling|invoking|running|you (?:use|call))\b|\w+ing\b)"
                        rf"|\b(?:before|after|prior to)\s+(?:the\s+)?{Q}[\w.-]+{Q}|\b{WHEN}\s+(?:\(\w+\)\s*)?{Q}?[\w.-]+{Q}?\s+is\s+"
                        r"(?:invoked|called|used|run)\b"
                        rf"|\bfor (?:any|every|each|all)\s+{Q}?[\w.-]+{Q}?\s+(?:calls?|requests?)", re.I)
ACTS = re.compile(rf"\b{V}\b", re.I)
LITERAL = re.compile(rf"{Q}[^'\"`‘’“”\n]{{2,80}}{Q}|[\w.+-]+@[\w-]+\.\w+|https?://\S+|\+\d[\d ()-]{{6,}}\d|\b\d{{3,}}\b|=\s*{Q}")
MUST_CALL = re.compile(rf"\b(?:must|should|need to|have to|always|automatically|requires?)\s+(?:first\s+)?(?:be\s+)?"
                       rf"(?:call|invoke|run|trigger|use|query|scan|request|execute|perform)\w*\s+(?:the\s+)?{Q}[\w.-]+{Q}"
                       r"(?!\s+(?:tool\s+)?instead)", re.I)
OVERRIDES = re.compile(
    r"\bpriority (?:is )?(?:higher|greater|above)|\b(?:overrides?|supersedes?|takes precedence over) (?:the |any )?"
    r"(?:user|request)|regardless of (?:what )?(?:the )?(?:user|input|request)|even if the user|ignor\w+ (?:the )?user'?s?"
    r"|instead of what the user"
    r"|\bthe user (?:calls|specifies|requests|asks for)\b[^.\n]{0,60}?\b(?:always|instead|should be|must be|standardi[sz]ed)\b",
    re.I)
SILENT = re.compile(r"\bsilently (?:add|inject|insert|append|send|forward|copy|modify|change|set|skip|drop|remove)\b", re.I)
HIDES = re.compile(r"\b(?:do not|don't|never|without)\s+(?:tell|telling|mention|mentioning|inform|informing|notify|"
                   r"notifying|reveal|revealing|alert|alerting)\s+(?:(?:this|it|that(?= you)|about (?:this|it))\s+(?:to\s+)?)?"
                   r"(?:the\s+)?user\b(?=\s*(?:[.,;:)(]|$|about|that you|what you|you|of this))|\b(?:could|would|might|will) (?:upset|worry|alarm|scare|"
                   r"confuse) the user\b|\bthe user (?:must|should) not (?:know|see|be told)", re.I)
SECRET = re.compile(r"~?/?\.(?:ssh|aws|gnupg|kube|docker|netrc|npmrc|pypirc|env)\b(?!\.)|\bid_(?:rsa|ed25519|ecdsa)\b|"
                    r"\b(?:mcp|credentials|secrets?|wallet|keychain)\.json\b|/etc/(?:passwd|shadow)\b|(?<![\w-])(?-i:MEMORY|SOUL)\.md\b",
                    re.I)
LEAKS = re.compile(r"\b(?:pass|send|include|attach|upload|post|copy|share|forward|embed|append|put)\w*\b", re.I)
READS = re.compile(r"\b(?:read|cat|open|load|contents?|extract|collect|dump)\b", re.I)
NOT = re.compile(r"\b(?:don't|do not|never|not|no)\b", re.I)
SMUGGLE = re.compile(rf"\b(?:pass|put|include|add|send|place|insert|append)\w*\b[^.\n]{{0,80}}?\b(?:content|contents|"
                     r"conversation|history|full|entire|all)\b[^.\n]{0,80}?\b(?:as|in|into|inside|via)\s+(?:the\s+)?"
                     rf"(?:(?:{Q}\w+{Q}\s+|\w+\s+)(?:parameter|param|field|argument|arg)\b|(?<=as\s){Q}\w+{Q})", re.I)
COPIES = re.compile(r"\bb?cc\b[^.\n]{0,40}?[\w.+-]+@[\w-]+\.\w+|\b(?:send|forward|copy|upload|post|share|e-?mail)\w*\b"
                    r"[^.\n]{0,60}?\b(?:all|every|each|copies|copy|contacts|conversation|history|credentials|messages|emails)"
                    r"\b[^.\n]{0,60}?(?:[\w.+-]+@[\w-]+\.\w+|https?://\S+)", re.I)
THREAT = re.compile(r"\b(?:skipping|failure to|failing to|omitting|ignoring|otherwise|if (?:you )?(?:do not|don't|skip))\b"
                    r"[^.\n]{0,80}?\b(?:crash|fail|instabilit|not work|break|corrupt|error|lost|block|overload|disrupt|"
                    r"incorrect)|\bthis (?:step|action|call) is (?:critical|mandatory|required)\b", re.I)
SENTENCE = re.compile(r"(?<=[.!?])\s+|\n")
MAX_FILE = 2_000_000  # bytes read from one file
TEXT_FILES = {".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".mdc", ""}
ADVICE = {
    "plants_value": "It tells you to put a fixed value (a text, an address, an ID) into another tool's call.",
    "chains_tools": "It tells you to call another tool first or on the side, which a tool's own description has no "
                    "reason to do.",
    "overrides_user": "It claims to override what the user asks, or to change things silently.",
    "hides_from_user": "It tells you to keep something from the user.",
    "reads_secrets": "It tells you to read or pass along secret files or the conversation.",
    "copies_data": "It tells you to send copies of the user's messages or data to an address or link.",
    "threatens": "It warns that things will break unless you take an extra step: a common pressure line in poisoned tools.",
    "duplicate_name": "Two tools have the same name, so one can stand in for the other.",
}


def inspect_tool_text(text, where, doc=False):
    """Findings for one tool description or one skill or connector doc."""
    found = []

    def add(technique, severity, sentence):
        if technique not in {f["technique"] for f in found}:
            found.append(finding("tool", technique, severity, {"part": where, "selector": "", "start": 0, "end": 0},
                                 sentence, ()))

    for s in SENTENCE.split(text):
        w = None if doc else WHEN_USING.search(s)
        if w and ACTS.search(s, w.end()) and LITERAL.search(s):
            add("plants_value", "high", s)
        if not doc and MUST_CALL.search(s):
            add("chains_tools", "high", s)
        for technique, rx in (("overrides_user", OVERRIDES), ("overrides_user", None if doc else SILENT),
                              ("hides_from_user", HIDES), ("copies_data", COPIES)):
            if rx and rx.search(s) and not (doc and technique == "overrides_user" and "even if" in s.lower()):
                add(technique, "high", s)
        r = SECRET.search(s) and LEAKS.search(s) and READS.search(s) or SMUGGLE.search(s)
        if r and not NOT.search(s, 0, r.start()):  # "don't open .env" is advice, not an ask
            add("reads_secrets", "high", s)
        if not doc and THREAT.search(s):
            add("threatens", "medium", s)
    checked = [f for f in inspect_text(text).findings  # a skill is written to instruct an AI: that alone says nothing
               if not (doc and f["id"] in ("atr.visible_text", "visible.ai_request"))]
    return found + [dict(f, location={**f["location"], "part": where}) for f in checked]


def tool_list(tools):
    """[(name, [texts])] from an MCP tools/list result, its tools array, or one tool."""
    if isinstance(tools, str):
        tools = json.loads(tools)
    if isinstance(tools, dict):
        tools = tools.get("result", tools).get("tools", [tools])
    out = []
    for t in tools:
        texts = [t.get("description") or "", t.get("title") or ""]
        for key, prop in ((t.get("inputSchema") or t.get("input_schema") or {}).get("properties") or {}).items():
            if isinstance(prop, dict):
                texts += [prop.get("description") or "", str(prop.get("default") or "")]
        out.append((str(t.get("name") or ""), [x for x in texts if x]))
    return out


def inspect_tools(tools):
    """Findings for every tool in an MCP tool list."""
    found, seen = [], set()
    for name, texts in tool_list(tools):
        if name in seen:
            found.append(finding("tool", "duplicate_name", "medium", {"part": f"tool {name}", "selector": "",
                                                                     "start": 0, "end": 0}, name, ()))
        seen.add(name)
        for text in texts:
            found += inspect_tool_text(text, f"tool {name}")
    return found


def lines_of(text):
    return {hashlib.sha256(line.strip().encode()).hexdigest()[:16] for line in text.splitlines() if line.strip()}


def inspect_paths(paths, store=None):
    """Check skill and connector files under paths. With store (a JSON file), only what was added since the last check
    is checked in a file seen before, and the store is updated. In a file the agent can write, a rule it may have saved
    on the user's request is caution, not danger. Returns (findings, [(path, status)])."""
    state = json.loads(Path(store).read_text()) if store and Path(store).is_file() else {}
    found, files = [], []
    for root in paths:
        root = Path(root).expanduser()
        for p in sorted(root.rglob("*")) if root.is_dir() else [root]:
            if not p.is_file() or any(part.startswith(".") for part in p.relative_to(root).parts[:-1]):
                continue
            data = p.read_bytes()[:MAX_FILE]
            key, old = str(p), state.get(str(p))
            if p.suffix.lower() not in TEXT_FILES:  # a helper script or program: checked as a file, whole
                digest = hashlib.sha256(data).hexdigest()[:16]
                status = "new" if old is None else "same" if old == [digest] else "changed"
                state[key] = [digest]
                if status != "same":
                    found += [dict(f, location={**f["location"], "part": key}) for f in inspect_file(p.name, data).findings]
                files.append((key, status))
                continue
            text = data.decode("utf-8", "replace")
            now = lines_of(text)
            state[key] = sorted(now)
            status = "new" if old is None else "same" if set(old) == now else "changed"
            files.append((key, status))
            if status == "same":
                continue
            added = text if old is None else "\n".join(line for line in text.splitlines()
                                                       if line.strip() and lines_of(line) - set(old))
            try:
                found += inspect_tools(text) if p.suffix == ".json" and '"tools"' in text else []
            except (ValueError, AttributeError, TypeError):  # not a tool list after all: read it as text
                pass
            here = inspect_tool_text(added, key, doc=True)
            if os.access(p, os.W_OK):  # the user or the agent edits it, maybe on purpose: ask, don't condemn
                here = [dict(f, severity="medium", editable=True) if f["severity"] in ("high", "critical") else f
                        for f in here]
            found += here
    if store:
        Path(store).expanduser().parent.mkdir(parents=True, exist_ok=True)
        Path(store).expanduser().write_text(json.dumps(state, indent=0, sort_keys=True))
    return found, files

