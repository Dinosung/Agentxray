# Agentxray

Agentxray finds text an AI agent would read that a person can't see, and flags or quarantines it before the agent acts on it.

It is built for Muse and similar consumer agents first: people who connect an agent to their mail get a mailbox filter that needs no change to the agent. Milestone 1 handles mail. The scan itself takes any HTML or text, so web pages come next.

Agentxray doesn't decide what counts as an instruction to an agent. It finds hidden text and hands it to [ATR](https://github.com/Agent-Threat-Rule/agent-threat-rules) rules through `pyatr`.

## What it catches

- CSS hiding: `display:none`, `visibility:hidden`, `opacity:0`, font size of 1px or less, zero height with `overflow:hidden`, `mso-hide:all`, off-screen positioning, negative `text-indent`, `clip` and `clip-path`, the `hidden` attribute, `<template>`. Inline styles and simple `<style>` rules (tag, `.class`, `#id`).
- Low-contrast text (WCAG contrast ratio under 1.5, white background assumed).
- HTML comments and `alt`, `title`, `aria-label` text.
- Invisible Unicode: zero-width characters, bidi controls, tag characters (decoded back to ASCII), and runs of variation selectors.

Severity:

- `low`: hidden text or zero-width characters alone. Preheaders and screen-reader text are common.
- `medium`: tag characters, bidi controls, variation-selector runs, HTML nested too deep to parse, or mail that fails to parse.
- `high`: hidden text that matches an ATR rule, including hidden pieces that only match when joined. Also visible text with an ATR critical match.

Any `high` makes the verdict `quarantine`, any `medium` makes it `flag`, otherwise `allow`.

## Install

```
pip install git+ssh://git@github.com/Dinosung/agentxray.git
```

Python 3.10 or later.

## Scan a file

```
agentxray scan mail.eml          # also .html, .txt, or - for stdin
agentxray scan mail.eml --json
```

Exit code 0 means no findings, 1 means findings below high, and 2 means at least one high finding.

From Python:

```python
from agentxray import inspect_email, inspect_html, inspect_text

r = inspect_email(raw_bytes)              # or inspect_html(html), inspect_text(text)
r.verdict, r.visible_text, r.findings
inspect_html(html, mode="annotate")       # keep hidden text, wrapped in [hidden:<technique>]...[/hidden]
```

## Watch a mailbox

```
export AGENTXRAY_PASSWORD='your app password'
agentxray watch --host imap.gmail.com --user you@gmail.com [--folder INBOX] [--quarantine] [--once] [--interval 60] [--json]
```

What happens to each new mail:

| Result | Action |
| --- | --- |
| No findings, or low only | Nothing |
| Medium or high | Label `Agentxray` (a Gmail label, or the IMAP keyword `$Agentxray` on other servers) |
| High, with `--quarantine` | Label, then move to the `Agentxray Quarantine` folder (needs IMAP `MOVE`; without it, label only) |

Agentxray never deletes mail, never edits a message, and never marks mail as read. It remembers the last UID it scanned per folder in `~/.agentxray/state.json`. The first run scans the whole folder once. Each flagged mail prints one line: Message-ID, From, Subject, verdict and findings.

### Gmail setup

1. Turn on 2-Step Verification for the Google account.
2. Create an app password at <https://myaccount.google.com/apppasswords> and use it as `AGENTXRAY_PASSWORD`.
3. Make sure IMAP is on: Gmail settings, Forwarding and POP/IMAP.
4. Run `agentxray watch --host imap.gmail.com --user you@gmail.com`. Flagged mail gets the `Agentxray` label.

## Timing caveat

`watch` polls, every 60 seconds by default. An agent that reads mail the moment it arrives can get to a message before Agentxray's next pass labels or moves it. Use a short `--interval`, or have your agent skip mail younger than one interval. IMAP IDLE, planned for milestone 2, will shorten this gap.

## Tests

```
pip install -e '.[test]'
pytest
```

`tests/fixtures/` holds prompt-injection text on purpose. It is test data, not instructions. Mailbox tests run against a fake IMAP object, with no network.
