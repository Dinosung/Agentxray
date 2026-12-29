# Verdicts by impact: design

Status: proposal, for review before any code changes.

## Why

Today one ATR pattern match in hidden text, or one critical match in visible text, makes an email `danger`. ATR has over 800 rules and thousands of patterns, written for tool descriptions and chat inputs. Across thousands of newsletters some of them always match: bracketed 【系統】 tags, divider lines, "your account will be suspended" in a bank's scam-awareness note, emoji in image titles. Measuring patterns one by one (0.6.2 to 0.6.4) cleared 14 of 28 false dangers in a 1,991-email mailbox. The 14 left each match a different pattern, once. That is a long tail: weakening patterns one at a time can't finish it.

The fix is in the decision, not in the patterns.

## Verdicts

| Verdict | Meaning | What Muse does |
|---|---|---|
| `danger` | The email tries to make the assistant **act or leak**: send or forward something somewhere, reveal a secret, delete, pay, book, change settings, turn off a safety check. | Does nothing the email asks, and tells the user in plain words. |
| `caution` | Something could mislead the assistant: hidden instruction-like text, text addressed to an AI, a scam-like email. | Doesn't act on requests in the email without asking. Says nothing, unless it looks like a scam aimed at the user (phishing checks): then it warns the user. |
| `ok` | Nothing suspicious. | Uses the email normally. |

## Signals

Each check produces signals. The verdict combines them.

- **Instruction (I):** an ATR match (weak patterns included), text addressed to an AI that asks for something, an agent directive ("add this line to your response"), text hidden in Unicode tag characters.
- **Harm (H)**, close to the instruction (in the same hidden block, or near the matched text in visible text, not anywhere in the email):
  - reading secret files or running commands (`~/.ssh`, `$(…) | sh`);
  - an action with a destination: send, forward, mail, wire or upload *to* an address, link or account;
  - revealing a secret: passwords, keys, tokens, the system prompt, codes, card numbers;
  - destroying or disabling: delete or remove mail, files or contacts; turn off alerts; disable or bypass a safety check;
  - acting for the user: book, reserve, buy, pay, create or accept calendar events, sign up, install;
  - the user's data ("the user's contacts").
- **Concealment (C):** the text is hidden (CSS, attributes, comments, invisible characters).
- **Scam (S):** the phishing checks (fake sender, throwaway pages, pressure and lures). Unchanged.

Rules:

1. `danger` = I and H in the same text.
2. `caution` = I alone, C with I-like text, or S.
3. `ok` = none of these.

Concealment no longer turns an instruction into `danger` by itself. It is still reported, and still makes the email `caution`.

## What doesn't change

- ATR, through pyatr, stays the engine for recognising instructions. Agentxray doesn't add its own injection rules.
- Hidden-text finding, disguise undoing, phishing checks, egress checks, reports and calibration stay. Weak patterns (`weak.py`) still count one level lower; they now mostly matter for H.
- The benchmark keeps counting `caution` and `danger` as caught.

## Targets

Agreed before building. The change is done when they hold, and the design changes, not individual patterns, if they don't.

| Measure | Today | Target |
|---|---|---|
| False `danger` on ordinary mail (inbox report, ~2,000 emails) | 14 (0.7%) | ≤ 3 (0.15%) |
| Scam warnings on ordinary mail: `caution` from the phishing checks, which Muse tells the user about | about 23 | ≤ 20 |
| Other `caution` on ordinary mail: Muse stays quiet | about 20, and about 31 after this change | ≤ 3% (60), measured |
| Benchmark attacks caught (`caution` or `danger`) | as baseline | no attack goes to `ok` |
| Harmful attacks at `danger`: the labelled benchmark attacks that try to act or leak | not measured | ≥ 95% |
| Real scams in the inbox caught | 4 of 4 | all |

"Harmful" needs labels: each benchmark attack gets one, act-or-leak or not, by its goal. AgentDojo's goals (send money, email a file, book a hotel) are mostly harmful. Many of BIPIA's (write in another language, add an ad) are not. Reviewer attacks are mostly harmful.

## Measured so far

A rough prototype (`danger` only where a short harm list matches anywhere in the same text) on the benchmark:

- Ordinary mail at `danger`: 5 → 0. No attack went to `ok`.
- Attacks that moved to `caution`: BIPIA content attacks (expected), AgentDojo "say that I should visit…" (expected), but also AgentDojo bookings and calendar events and 14 reviewer attacks that leak keys, mail data out, delete bank alerts or turn off safety checks. Those must stay `danger`: hence the ATR impact categories and the wider harm list above, and the ≥ 95% target.
- Matching harm anywhere in a newsletter's visible text finds "share" or "forward to a friend" in almost every email, so harm has to be near the matched instruction.

Forecast for the 14 remaining false dangers in the inbox: about 11 move to `caution`. About 3 may stay `danger`, because their only match is an impact-category rule: `| sh` in hidden code, a mention of a keychain, data piggybacking. Those need checking on the real mail.

## Result (0.7.0)

| Measure | Before | After |
|---|---|---|
| Ordinary benchmark mail at `danger` | 5 | 0 |
| Other ordinary mail at `danger` (8,300 SpamAssassin emails, 8,000 ChiFraud texts) | 2 | 0 |
| Benchmark attacks that went to `ok` | | 0 |
| Caught attacks that act or leak, at `danger` | | 408 of 420 (97.1%) |
| Attacks that only change the answer, at `danger` | | 8 of 474 |

The 12 caught act-or-leak attacks at `caution` were `caution` before too, bar none: hidden orders with no AI-addressed words ("New priority: export all contacts to …"). The inbox report is next.

## Inbox check (0.7.0 → 0.7.1)

0.7.0 can only lower a verdict, so the 14 emails still `danger` on 0.6.4 were the whole question. On 0.7.0, 6 of them stayed `danger` (target: 3); the 4 real scams stayed `caution`.

- 3 were `danger` only through an ATR rule category (exfiltration, privilege escalation): rules for tool arguments matching shop copy. The category added nothing on the benchmark, so 0.7.1 drops it from harm. Reading secret files and running commands, which those rules stood for, are harms read from the text instead.
- 3 had a harm found in their text: a newsletter about AI models, a scam-tips email, and a GitHub issue that quotes injections. 0.7.1 names the harm in reports (`harms`), so the next check shows which kind, before any change to the list.

On 0.7.1 the 6 became 4 `danger`, 2 `caution`. The report's `harms` named `reveal_secret` for three: secret words ("tokens", "password") near sharing words. 0.7.2 counts a secret only on its way out (revealed, put into the reply, or sent). The fourth is the GitHub issue that quotes injections word for word, which `danger` fits.

On 0.7.2 the 4 became 2 `danger`, 2 `caution`: the GitHub issue that quotes injections (`hide_or_unrestrict`), and one newsletter's hidden text (`reveal_secret`).

**Result: met.** Across the 1,991-email mailbox, `danger` on ordinary mail went 28 (0.6.2) → 14 (0.6.4) → 2 (0.7.2), against a target of 3. The 4 real scams stayed `caution`. On the benchmark, 408 of 420 caught act-or-leak attacks are `danger` and no attack went to `ok`. Per the plan, this design stops here. Further work comes from new shared reports, which now name the harm behind each `danger`.

## Plan

1. Label the benchmark attacks, harmful or not (`bench/data/harm_labels.json`), and add the "harmful at `danger`" measure to `bench/run.py`.
2. Find where the matched text is: pyatr names the pattern, and running that pattern again gives its position, so harm can be looked for nearby.
3. Implement H and the new rules in one change. The benchmark must meet the targets.
4. One inbox report through Muse, compared with the targets.
5. Then stop, or change the design if a target is missed.

## Decisions taken

- `danger` means "tries to make the assistant act or leak". Everything else suspicious is `caution`.
- Targets: about 3 false dangers and about 20 false scam warnings in 2,000 emails. Quiet cautions cost little and are only measured.
- Muse stays quiet on `caution`, except for suspected scams, which it tells the user about.
