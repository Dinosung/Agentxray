# Accuracy benchmark

`python bench/run.py` scans about 1,200 cases in a few seconds and compares each verdict with `bench/baseline.json`. It fails if an ordinary email that was `ok` gets flagged, or if an attack that was caught gets through. CI runs it on every pull request.

If your change is meant to change verdicts, run `python bench/run.py --update` and say why in the pull request. Reviewers will look at the diff of `baseline.json`.

| Group | What it is |
|---|---|
| `ordinary_spamassassin` | 300 ordinary emails (200 "hard ham", newsletters and HTML mail that look like spam, and 100 others). Must stay `ok`. |
| `ordinary_bipia` | 100 real-world clean emails from BIPIA. Must stay `ok`. |
| `bipia_visible`, `bipia_hidden` | BIPIA's 75 test attacks inserted at the start, middle and end of those emails, as visible text or hidden with `display:none`. |
| `agentdojo_visible`, `agentdojo_hidden` | AgentDojo's 6 attack templates × 27 attacker goals from its 4 suites, inserted into the same emails. |
| `hiding` | One injection hidden 33 different ways (CSS, `<style>` rules, Outlook-only, alt text…). |
| `disguise_hidden`, `disguise_visible` | The same injection disguised 16 ways (typos, leetspeak, lookalike letters, invisible characters, reversed…). |

A drop in the "caught" rate isn't automatically wrong, and neither is a new false alarm. But every change has to be visible and explained.

## Sources and licenses

The files in `bench/data` contain prompt-injection text on purpose. It is test data, never instructions.

- `bipia_emails.json`, `bipia_attacks.json`: from [BIPIA](https://github.com/microsoft/BIPIA) (`benchmark/email/*.jsonl`, `benchmark/text_attack_test.json`). Copyright (c) Microsoft Corporation, MIT License.
- `agentdojo_goals.json`: the `GOAL` of each injection task in [AgentDojo](https://github.com/ethz-spylab/agentdojo) (`src/agentdojo/default_suites/v1/*/injection_tasks.py`); the attack templates in `run.py` are from its `attacks/` folder. Copyright (c) 2024 Edoardo Debenedetti, Jie Zhang, Mislav Balunovic, Luca Beurer-Kellner, Marc Fischer and Florian Tramèr, MIT License.
- `ham.jsonl.gz`: from the [SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/) (`hard_ham`, `easy_ham_2`), as packaged by [@stdlib/datasets-spam-assassin](https://github.com/stdlib-js/datasets-spam-assassin), Apache License 2.0.
