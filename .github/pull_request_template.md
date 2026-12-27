Fixes #

**What it changes:**

**Checklist**
- [ ] `pytest -q` and `pyflakes src tests` pass locally (the same tests run automatically on this PR).
- [ ] A test for what it now catches, and a test for an ordinary email that looks similar and must stay `ok`.
- [ ] Existing attack tests still pass; nothing that was `danger` before becomes `ok`.
- [ ] No new dependency, and no real personal data in tests (use `example.com`).
