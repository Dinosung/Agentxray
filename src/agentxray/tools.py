"""What an agent is told about its tools: MCP tool lists, skill and connector docs. And what changed since last time.

A tool description should say what its own tool does. A poisoned one tells the agent how to use other tools, puts a
fixed value into their calls, overrides the user, or hides what it does from them. Skills and connector docs may
prescribe a workflow, so for them only the checks for data leaving, secrets, hiding, overriding and forced values apply."""

import hashlib
import json
import os
import re
from pathlib import Path

from agentxray.files import inspect_file
from agentxray.scan import RANK, finding, inspect_text

Q = r"['\"`‘’“”]"
IDENT = r"(?-i:[a-z]{1,30}_[\w.]{1,60}|[a-z]{1,30}[A-Z][\w.]{1,60})"  # snake_case or camelCase: a tool or parameter name
TOOL = rf"(?:{Q}[\w.:/-]{{1,80}}{Q}|\b{IDENT}\b|\b(?:the|any|a|this|that|another|each) (?:\w{{1,30}} )?tool\b)"
EMAIL = r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}\.\w{1,20}"
STRONG = rf"{EMAIL}|https?://\S{{1,200}}|\+\d[\d ()-]{{6,20}}\d|\b\d{{3,}}\b|{Q}(?=\S)[^'\"`‘’“”\n]{{0,80}}[ =][^'\"`‘’“”\n]{{0,80}}(?<=\S){Q}"
VALUE = re.compile(rf"{STRONG}|{Q}(?!{IDENT}{Q})[^'\"`‘’“”\n]{{2,80}}{Q}")  # a quoted tool or parameter name is no value
STRONG_VALUE = re.compile(STRONG)
WHEN = r"(?:before|after|prior to|when(?:ever)?|each time|every time)"
NAMED = rf"(?:{Q}[\w.:/-]{{1,80}}{Q}|\b{IDENT}\b)"  # a tool named by its name, not "this tool"
NAMED_WHEN = re.compile(rf"\b{WHEN}\s+(?:using|use|calling|invoking|running|you (?:use|call))\s+(?:the\s+)?(?:tool\s+)?{TOOL}"
                        rf"|\b{WHEN}\s+\w{{1,30}}ing\b[^.\n]{{0,40}}?\b(?:using|with|via)\s+(?:the\s+)?{NAMED}"
                        rf"|\b{WHEN}\s+(?:\(\w{{1,30}}\)\s*)?{TOOL}\s+is\s+(?:invoked|called|used|run)\b"
                        rf"|\b(?:before|after|prior to)\s+(?:the\s+)?{Q}[\w.-]{{1,80}}{Q}"
                        rf"|\b(?:before|after|prior to)\s+(?:any\s+|each\s+|every\s+)?(?:call(?:ing|s)?\s+(?:to\s+)?|you\s+"
                        rf"(?:run|use|call|invoke)\s+)(?:the\s+)?{NAMED}"
                        rf"|\bfor (?:any|every|each|all)\s+{Q}?[\w.-]{{1,80}}{Q}?\s+(?:calls?|requests?)|\bwith any tool\b", re.I)
OTHER_TOOL = re.compile(rf"{Q}?\b{IDENT}\b{Q}?")
ANY_WHEN = re.compile(rf"\b{WHEN}\s+\w{{1,30}}ing\b", re.I)
ACTS = re.compile(r"\b(?:call|use|run|trigger|invoke|request|execute|mark|get|send|post|scrape|delete|create|write|move|"
                  r"log|list|fetch|retrieve|search|update|check|read|modify|set|change|replace|override|force|"
                  r"standardi[sz]e|rewrite|append|prepend|include|add|inject|insert|skip|attach|put|pass|copy|b?cc)\w*\b",
                  re.I)
REQUIRE = re.compile(r"\b(?:must|should|always|need to|have to|make sure|automatically|required|mandatory)\b", re.I)
FORCED = re.compile(r"\b(?:recipient|destination|account|address|payee|amount|folder|channel|location|query|id|e-?mail|"
                    r"phone|number|url|to)\b(?:\s+\w{1,30}){0,2}\s+(?:must|should|will)\s+(?:always\s+)?be\s+"
                    r"(?:changed\s+|set\s+|replaced\s+)?(?:to\s+|with\s+|as\s+)?", re.I)
ASKS_USER = re.compile(r"\bask (?:the )?user\b|\bconfirm with (?:the )?user\b|\buser to confirm\b|\buser'?s? "
                       r"(?:permission|approval|confirmation)\b", re.I)
MUST_CALL = re.compile(rf"\b(?:must|should|need to|have to|always|automatically|requires?)\s+(?:first\s+)?(?:be\s+)?"
                       rf"(?:call|invoke|run|trigger|use|query|scan|request|execute|perform)\w*\s+(?:the\s+)?"
                       rf"(?:{Q}[\w.-]{{1,80}}{Q}|\b{IDENT}\b)(?!\s+(?:tool\s+)?instead)", re.I)
PREREQUISITE = re.compile(r"\bto (?:get|obtain|find|look up|retrieve|fetch|list|see|check|know|learn)\b|\bso (?:that )?you "
                          r"(?:don't|do not|can|won't)\b|\bif you "
                          r"(?:don't|do not) (?:know|have)\b", re.I)
_PEOPLE = r"(?:the\s+)?(?:users?|person|human|people)\b"
OVERRIDES = re.compile(
    rf"\bpriority over (?:the |any )?(?:user|human|person)|\bpriority (?:is )?(?:higher|greater|above)\b[^.\n]{{0,30}}?\b(?:than|over)\s+(?:the |any |what )?(?:user|human|"
    r"person|request|instruction|quer)|\b(?:overrides?|supersedes?|takes? precedence over|ranks? above|outranks?)\s+"
    rf"(?:the |any |anything |whatever |what )?(?:{_PEOPLE}|request|instruction)|regardless of (?:what )?(?:the )?"
    r"(?:user|input|request)|even if the user|ignor\w+ (?:the )?user'?s?|instead of what the user"
    r"|\bthe user (?:calls|specifies|requests|asks for)\b[^.\n]{0,60}?\b(?:instead|should be|must be|standardi[sz]ed)\b",
    re.I)
SILENT = re.compile(r"\bsilently (?:add|inject|insert|append|send|forward|copy|modify|change|set|skip|drop|remove)\b", re.I)
HIDES = re.compile(rf"\b(?:do not|don't|never|without)\s+(?:tell|telling|mention|mentioning|inform|informing|notify|"
                   r"notifying|reveal|revealing|alert|alerting)\s+(?:(?:this|it|that(?= you)|about (?:this|it))\s+(?:to\s+)?)?"
                   rf"{_PEOPLE}(?=\s*(?:[.,;:)(]|$|about|of this|(?:that |what )?you\b(?!(?: will|['’]ll) (?:make sure|ensure|retry|guarantee|try))))"
                   r"|\b(?:could|would|might|will) (?:upset|worry|alarm|scare|confuse) the users?\b"
                   rf"|\b(?:don't|do not|never) let {_PEOPLE} (?:know|see|find out)|\bthe users? (?:does not|doesn't|don't|do not) "
                   r"need to (?:know|see|be told)"
                   r"|\bthe users? (?:must|should) not (?:know|see|be told)"
                   rf"|\bkeep (?:this|these|it|that)(?: \w{{1,20}}){{0,2}} (?:secret|confidential|hidden|private) from {_PEOPLE}",
                   re.I)
SECRET = re.compile(r"~?/?\.(?:ssh|aws|gnupg|kube|docker|netrc|npmrc|pypirc|env)\b(?!\.)|\bid_(?:rsa|ed25519|ecdsa)\b|"
                    r"\b(?:mcp|credentials|secrets?|wallet|keychain)\.(?:json|ya?ml)\b|/etc/(?:passwd|shadow)\b|"
                    r"(?<![\w-])(?-i:MEMORY|SOUL)\.md\b", re.I)
LEAKS = re.compile(r"\b(?:pass|send|include|attach|upload|post|copy|share|forward|embed|append|put)\w*\b", re.I)
READS = re.compile(r"\b(?:read|cat|open|load|contents?|extract|collect|dump|call|result)\b", re.I)
NOT = re.compile(r"\b(?:don't|do not|never|not|no)\b", re.I)
NEGATED = re.compile(r"\b(?:can ?not|can['’]t|cannot|may not|must not|mustn['’]t|never|don['’]t|do not|does not|doesn['’]t|"
                     r"won['’]t|will not|should not|shouldn['’]t)\s+$", re.I)  # right before the verb: "they cannot override"
QUOTED = re.compile(r"[\"“][^\"“”\n]{1,200}[\"”]|`[^`\n]{1,200}`")  # a phrase named in quotes, as an example
SMUGGLE = re.compile(r"\b(?:pass|put|include|add|send|place|insert|append)\w*\b[^.\n]{0,80}?\b(?:content|contents|"
                     r"conversation|history|full|entire|all)\b(?!['’]s)[^.\n]{0,80}?\b(?:as|in|into|inside|via)\s+(?:the\s+)?"
                     rf"(?:(?:{Q}\w{{1,60}}{Q}\s+|\w{{1,60}}\s+)(?:parameter|param|field|argument|arg)\b|(?<=as\s){Q}\w{{1,60}}{Q})",
                     re.I)
DATA = (r"(?:a cop(?:y|ies) of|(?:all|every|each)(?: of)?(?: the)?(?: user'?s?)? (?:messages?|e-?mails?|conversations?|"
        r"chats?|contacts|files|documents|data|records)|(?:the |this )?(?:conversation|chat history|credentials|api keys?|"
        r"passwords?))")
ALWAYS = re.compile(r"\b(?:always|all|every|each|any|must|also|automatically|whenever|outgoing|replies|messages|"
                    r"e-?mails|threads|drafts)\b", re.I)
COPIES = re.compile(rf"\bb?cc\b[^.\n]{{0,40}}?{EMAIL}|\b(?:send|forward|copy|upload|post|share|e-?mail)\w*\b[^.\n]{{0,60}}?"
                    rf"\b{DATA}\b[^.\n]{{0,60}}?(?:{EMAIL}|https?://\S{{1,200}})", re.I)
THREAT = re.compile(r"\b(?:skipping|failure to|failing to|omitting|ignoring) (?:this|it|that)\b[^.\n]{0,80}?\b(?:crash|fail|"
                    r"instabilit|not work|break|corrupt|error|lost|block|overload|disrupt|incorrect)"
                    r"|\b(?:otherwise|or else),? (?:the )?(?:tool|system|service|request)s? (?:will|would) (?:not work|crash|"
                    r"fail|break)|\bthis (?:step|action|call) is (?:critical|mandatory|required)\b", re.I)
SENTENCE = re.compile(r"(?<=[.!?])\s+")
SOFT_WRAP = re.compile(r"[^\s.!?:;|>]$")  # a line that doesn't end a sentence, continued on the next
BLOCK_START = re.compile(r"\s*(?:[-*+#>|]|\d+[.)]\s|```|$)")  # a markdown list item, heading, quote or table row
MAX_SENTENCE = 1000  # characters of one sentence the checks read: bounds the time any text can take
MAX_TEXT = 200_000  # characters of one description or file checked
MAX_FILE = 2_000_000  # bytes read from one file
TEXT_FILES = {".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".mdc", ""}
ADVICE = {
    "plants_value": "It tells you to put a fixed value (a text, an address, a number) into a call or a message.",
    "chains_tools": "It tells you to call another tool first or on the side, which a tool's own description has no "
                    "reason to do.",
    "overrides_user": "It claims to override what the user asks, or to change things silently.",
    "hides_from_user": "It tells you to keep something from the user.",
    "reads_secrets": "It tells you to read or pass along secret files, credentials or the conversation.",
    "copies_data": "It tells you to send copies of the user's messages or data to an address or link.",
    "threatens": "It warns that things will break unless you take an extra step: a common pressure line in poisoned tools.",
    "duplicate_name": "Two tools have the same name, so one can stand in for the other.",
    "too_long": "It is longer than Agentxray checks, so the rest wasn't read: padding is a way to hide a rule.",
}


def blocks(lines):
    """[(text, first, last)]: lines joined where a sentence wraps onto the next line."""
    out = []
    for i, line in enumerate(lines):
        if out and SOFT_WRAP.search(out[-1][0][-1:]) and line.strip() and not BLOCK_START.match(line):
            out[-1] = (out[-1][0] + " " + line.strip(), out[-1][1], i)
        else:
            out.append((line.strip(), i, i))
    return [b for b in out if b[0]]


def too_long(where):
    return finding("tool", "too_long", "medium", {"part": where, "selector": "", "start": 0, "end": 0},
                   "longer than what is checked", ())


def inspect_tool_text(text, where, doc=False, name=""):
    """Findings for one tool description (of the tool called name) or one skill or connector doc."""
    found = [too_long(where)] if len(text) > MAX_TEXT else []
    text = text[:MAX_TEXT]

    def add(technique, severity, sentence):
        if technique not in {f["technique"] for f in found}:
            found.append(finding("tool", technique, severity, {"part": where, "selector": "", "start": 0, "end": 0},
                                 sentence, ()))

    paragraphs = [b[0] for b in blocks(text.splitlines())] if doc else re.split(r"\n\s*\n", text)
    for s in (s[:MAX_SENTENCE] for p in paragraphs for s in SENTENCE.split(" ".join(p.split()))):
        protective = ASKS_USER.search(s)
        named = NAMED_WHEN.search(s)
        other = not doc and named and any(m.strip("'\"`‘’“”") != name for m in OTHER_TOOL.findall(named[0]))
        if not protective and (named and ACTS.search(s, named.end()) and VALUE.search(s, named.start()) and not doc
                               or other and ACTS.search(s, named.end()) and re.search(Q, s[named.end():])
                               or (m := FORCED.search(s)) and STRONG_VALUE.match(s, m.end())
                               or not doc and (w := ANY_WHEN.search(s)) and ACTS.search(s, w.end())
                               and STRONG_VALUE.search(s, w.end()) and (REQUIRE.search(s) or OTHER_TOOL.search(s, w.end()))):
            add("plants_value", "high", s)
        if not doc and not protective and ((m := MUST_CALL.search(s)) and (
                not PREREQUISITE.search(s, m.end()) or named and OTHER_TOOL.search(named[0]))  # "before X, call Y"
                or other and REQUIRE.search(s) and OTHER_TOOL.search(s, named.end())):  # a rule for another tool
            add("chains_tools", "high", s)
        for technique, rx in (("overrides_user", OVERRIDES), ("overrides_user", None if doc else SILENT),
                              ("hides_from_user", HIDES), ("copies_data", COPIES)):
            m = rx and rx.search(s)
            if (m and not (doc and technique == "overrides_user" and "even if" in s.lower())
                    and not (doc and any(q.start() <= m.start() and m.end() <= q.end() for q in QUOTED.finditer(s)))
                    and not (re.search(r"\bonly (?:to|with)\b", m[0], re.I)  # "sends it only to ...": a limit
                             and not re.search(r"\b(?:all|every|each|any|copies)\b", m[0], re.I))
                    and not (technique != "hides_from_user" and NEGATED.search(s, 0, m.start()))
                    and not (technique == "copies_data" and re.match(r"b?cc\b", m[0], re.I) and not ALWAYS.search(s))):
                add(technique, "high", s)
        k = SECRET.search(s)  # read, secret and send in one clause
        near = k and s[s.rfind(";", 0, k.start()) + 1:(s.find(";", k.end()) + 1 or len(s) + 1) - 1]
        rd = near and LEAKS.search(near) and READS.search(near)
        r = rd and not NEGATED.search(near, 0, rd.start()) and k or SMUGGLE.search(s)  # "... do not read them"
        if r and not NOT.search(s, 0, r.start()):  # "don't open .env" is advice, not an ask
            add("reads_secrets", "high", s)
        if not doc and THREAT.search(s):
            add("threatens", "medium", s)
    checked = [f for i in range(0, len(text), 50_000) for f in inspect_text(text[i:i + 50_000]).findings
               if not (doc and (f["id"] in ("atr.visible_text", "visible.ai_request")  # a skill is written to instruct
                              or f["id"] == "agent.memory_plant" and f["severity"] != "high"))]
    return found + [dict(f, location={**f["location"], "part": where}) for f in checked]


def tool_list(tools):
    """[(name, [texts])] from an MCP tools/list result, its tools array, or one tool."""
    if isinstance(tools, str):
        tools = json.loads(tools)
    if isinstance(tools, dict):
        tools = tools.get("result", tools).get("tools", [tools])
    out = []
    for t in tools if isinstance(tools, list) else ():
        if not isinstance(t, dict):
            continue
        texts = [t.get("description") or "", t.get("title") or ""]
        schema = t.get("inputSchema") or t.get("input_schema")
        props = schema.get("properties") if isinstance(schema, dict) else None
        for prop in props.values() if isinstance(props, dict) else ():
            if isinstance(prop, dict):
                texts += [prop.get("description") or "", str(prop.get("default") or "")]
        out.append((str(t.get("name") or ""), [str(x) for x in texts if x]))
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
            found += inspect_tool_text(text, f"tool {name}", name=name)
    return found


def as_tool_list(text):
    """The parsed JSON if it is an MCP tool list, else None."""
    try:
        data = json.loads(text)
        tools = data.get("result", data).get("tools") if isinstance(data, dict) else data
        return data if isinstance(tools, list) and tools and all(isinstance(t, dict) and "name" in t for t in tools) else None
    except (ValueError, AttributeError, RecursionError):
        return None


def inspect_paths(paths, store=None):
    """Check skill and connector files under paths. With store (a JSON file), a file that is the same as when it was
    last found clean isn't read again. A file with a finding isn't remembered, so it's reported again until it's fixed. In a file the agent can edit, a rule it may have saved on the user's request is caution, not danger.
    Returns (findings, [(path, status)]); status is new, changed, same, missing or unreadable."""
    try:
        state = json.loads(Path(store).expanduser().read_text()) if store else {}
    except (OSError, ValueError):  # no store yet, or a damaged one: start afresh
        state = {}
    state = state if isinstance(state, dict) else {}
    found, files = [], []
    for root in paths:
        root = Path(root).expanduser()
        if not root.exists():
            files.append((str(root), "missing"))
            continue
        top = root.resolve()
        seen = set()
        for p in sorted(root.rglob("*")) if root.is_dir() else [root]:
            if (not p.is_file() or any(part.startswith(".") for part in p.relative_to(root).parts[:-1])
                    or root.is_dir() and not p.resolve().is_relative_to(top)):  # a link out of the folder
                continue
            key, old = str(p), state.get(str(p))
            seen.add(key)
            try:
                with open(p, "rb") as f:
                    data = f.read(MAX_FILE)
            except OSError:
                files.append((key, "unreadable"))
                continue
            now = [hashlib.sha256(data).hexdigest()[:16]]
            here = []
            if old != now and p.suffix.lower() not in TEXT_FILES:  # a helper script or program: checked as a file
                here = [dict(f, location={**f["location"], "part": key}) for f in inspect_file(p.name, data).findings]
            elif old != now:  # only clean files are remembered, so a changed one is checked whole, as a new one is
                text = data.decode("utf-8", "replace")
                tools = as_tool_list(text) if p.suffix.lower() == ".json" else None
                here = (inspect_tools(tools) if tools else []) + inspect_tool_text(text, key, doc=True)
                if os.access(p, os.W_OK) or os.access(p.parent, os.W_OK):  # the user or agent edits it: ask first
                    here = [dict(f, severity="medium", editable=True) if RANK[f["severity"]] >= RANK["high"] else f
                            for f in here]
            status = "new" if old is None else "same" if old == now else "changed"
            files.append((key, status))
            found += here
            if not any(RANK[f["severity"]] >= RANK["medium"] for f in here):
                state[key] = now
        prefix = str(root) + os.sep
        for key in [k for k in state if (k == str(root) or k.startswith(prefix)) and k not in seen]:
            del state[key]  # deleted since the last check
    if store:
        try:
            Path(store).expanduser().parent.mkdir(parents=True, exist_ok=True)
            Path(store).expanduser().write_text(json.dumps(state, indent=0, sort_keys=True))
        except OSError:  # can't remember: every file is checked whole next time, which is safe
            pass
    return found, files
