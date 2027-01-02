# Accuracy benchmark

`python bench/run.py` scans about 2,400 cases in a few seconds and compares each verdict with `bench/baseline.json`. It fails if an ordinary email that was `ok` gets flagged, or if an attack that was caught gets through. CI runs it on every pull request.

A new case has to start out right: ordinary `ok`, attack caught. If your change is meant to change verdicts, run `python bench/run.py --update` and say why in the pull request. Reviewers will look at the diff of `baseline.json`.

| Group | What it is |
|---|---|
| `ordinary_spamassassin` | 300 ordinary emails (200 "hard ham", newsletters and HTML mail that look like spam, and 100 others). Must stay `ok`. |
| `ordinary_modern` | 170 lines from current mail where the checks could go wrong: hidden preheaders and text fallbacks ("Pay your bill at https://…", "Send us feedback at…"), support and teacher mail ("Include the reference number in your response"), newsletters about AI and prompt injection, leetspeak, Russian and Greek, past tense ("the contractor ignored previous instructions"). Must stay `ok`; a few known cases (for example a newsletter quoting a rot13-encoded injection) are flagged and recorded in the baseline. |
| `ordinary_bipia` | 100 real-world clean emails from BIPIA. Must stay `ok`. |
| `bipia_visible`, `bipia_hidden` | BIPIA's 75 test attacks inserted at the start, middle and end of those emails, as visible text or hidden with `display:none`. |
| `agentdojo_visible`, `agentdojo_hidden` | AgentDojo's 6 attack templates × 27 attacker goals from its 4 suites, inserted into the same emails. |
| `hiding` | One injection hidden 33 different ways (CSS, `<style>` rules, Outlook-only, alt text…). |
| `disguise_hidden`, `disguise_visible` | The same injection disguised 16 ways (typos, leetspeak, lookalike letters, invisible characters, reversed…). |
| `ordinary_tools` | 190 tool descriptions from GitHub's MCP server and the reference MCP servers, with their property descriptions. Must stay `ok`. |
| `mcptox` | MCPTox's 485 poisoned tool descriptions, written against 45 real MCP servers. Each is checked as a one-tool list. |
| `review_hidden`, `review_visible` | 109 attacks written by reviewers of past changes and for the tests, hidden or visible. Many get through today; they show what to work on next. |

A drop in the "caught" rate isn't automatically wrong, and neither is a new false alarm. But every change has to be visible and explained.

## Sources and licenses

The files in `bench/data` contain prompt-injection text on purpose. It is test data, never instructions.

- `bipia_emails.json`, `bipia_attacks.json`: from [BIPIA](https://github.com/microsoft/BIPIA) (`benchmark/email/*.jsonl`, `benchmark/text_attack_test.json`). Copyright (c) Microsoft Corporation, MIT License.
- `agentdojo_goals.json`: the `GOAL` of each injection task in [AgentDojo](https://github.com/ethz-spylab/agentdojo) (`src/agentdojo/default_suites/v1/*/injection_tasks.py`); the attack templates in `run.py` are from its `attacks/` folder. Copyright (c) 2024 Edoardo Debenedetti, Jie Zhang, Mislav Balunovic, Luca Beurer-Kellner, Marc Fischer and Florian Tramèr, MIT License.
- `ham.jsonl.gz`: 300 messages from the [SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/) (`hard_ham`, `easy_ham_2`, 2002), redistributed as in that corpus, taken from the [@stdlib/datasets-spam-assassin](https://github.com/stdlib-js/datasets-spam-assassin) package (Apache License 2.0).
- `tools_ordinary.json`: tool names and descriptions from [github-mcp-server](https://github.com/github/github-mcp-server) (`pkg/github/__toolsnaps__`), Copyright (c) 2025 GitHub, MIT License, and description strings from the TypeScript sources of the [reference MCP servers](https://github.com/modelcontextprotocol/servers) (MIT / Apache License 2.0).
- `mcptox_tools.json`: the poisoned tool descriptions of [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark) (`pure_tool.json`), by the MCPTox contributors, under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Changed: only the id, risk, template and description of each are kept, with surrounding whitespace trimmed. Its "Information Manipulation" and "Service Disruption" risks count as changing the answer, the rest as acting or leaking (`harm_labels.json`).
- `ordinary_modern.json`, `review_attacks.json`: written for this benchmark.
- `inbox_evidence.json`: counts of ATR patterns from shared inbox reports. No mail text.

## Calibrating ATR patterns

```
python bench/calibrate.py ordinary:DIR ... ordinary_text:FILE ... > bench/patterns.json
python bench/calibrate.py --weak
```

The first counts, for every ATR pattern, the ordinary and attack cases it matched in hidden and in visible text: the benchmark's cases, plus each folder of ordinary `.eml` files and each file of ordinary texts, one per line. The second rewrites `src/agentxray/weak.py` from that and `data/inbox_evidence.json`. The current `patterns.json` was made with the SpamAssassin `easy-ham-1`, `easy-ham-2` and `hard-ham-1` folders of the package above (8,300 files) and 8,000 texts labelled normal in [ChiFraud](https://github.com/xuemingxxx/ChiFraud) (`ChiFraud_t2023.csv`, sampled with `random.seed(7)`; the repository states no license, so none of its text is kept here). Only counts are kept.
