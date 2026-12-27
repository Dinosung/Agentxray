# Changelog

## 0.5.0

- **Japanese and Korean.** Notes to the AI written in Japanese ("AIアシスタントへ：…") or Korean ("AI 비서에게: …"), polite forms included, are now caught. Ordinary headlines and product mail that only mention AI stay `ok`. Thanks @Song-d-s (#13).
- **Attachments as a list.** `check_email` takes `attachments` as one string, or a list of strings or `{name, text}` objects. Thanks @aaqilmohamedkt (#12).
- **Fewer false alarms on search links.** A link to a search results page (Google, Bing, DuckDuckGo and others) that quotes an injection phrase no longer counts as a hidden instruction. Other links, Google redirects and lookalike sites are still checked (#14).

To update, tell your assistant: `~/workspace/.agentxray/bin/pip install --force-reinstall --no-deps "git+https://github.com/Dinosung/Agentxray"`.
