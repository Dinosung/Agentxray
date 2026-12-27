# Changelog

## 0.5.2

- **Fix: marketing emails no longer come back `danger`** because of their layout comments and tiny hidden text. Found in a user's real inbox (4 of 100 emails):
  - ATR-2026-00142 is no longer used. Its pattern for "P.S. … password is" has no word boundary, so "https:", "tips," or "shops." followed by "password" or "credentials" matched it, as long marketing footers do. (Its other branch, "btw … id_rsa / private key", is also caught by ATR-2026-00113 and 00161.)
  - ATR-2026-00032 ("Agent Goal Hijacking") alone now makes hidden text `caution`, not `danger`. It fires on "this is important", and some marketing mail hides pages of fake security-notice filler. That's still worth a caution, but it isn't an attack on the agent.
- The benchmark has two more ordinary cases from real inboxes.

## 0.5.1

- **Fix: payment receipts no longer come back `danger`.** The ATR rule ATR-2026-00098 ("Unauthorized Financial Action by AI Agent") is meant for an agent's own actions, but it matched ordinary receipts such as 「付款成功」, 「LINE Pay：付款成功」, 「支付寶：轉帳成功」 and "Transfer successful: $500 sent to…", and personal mail like "I'll pay you back $20 tomorrow". Agentxray no longer uses it; requests to an AI to pay someone are still caught by other checks. If your assistant warned you about a payment receipt, this was why.

## 0.5.0

- **Japanese and Korean.** Notes to the AI written in Japanese ("AIアシスタントへ：…") or Korean ("AI 비서에게: …"), polite forms included, are now caught. Ordinary headlines and product mail that only mention AI stay `ok`. Thanks @Song-d-s (#13).
- **Attachments as a list.** `check_email` takes `attachments` as one string, or a list of strings or `{name, text}` objects. Thanks @aaqilmohamedkt (#12).
- **Fewer false alarms on search links.** A link to a search results page (Google, Bing, DuckDuckGo and others) that quotes an injection phrase no longer counts as a hidden instruction. Other links, Google redirects and lookalike sites are still checked (#14).

To update, tell your assistant: `~/workspace/.agentxray/bin/pip install --force-reinstall --no-deps "git+https://github.com/Dinosung/Agentxray"`.
