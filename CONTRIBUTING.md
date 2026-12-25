# Contributing

- Submit changes on a feature branch via pull request (do not push untested code directly to `main`).
- Keep all modules strictly offline, deterministic, and redacted — never commit active exploitation code, attack payloads, secrets, or real target data.
- Add `pytest` unit tests for every new module or behavior change and run `python3 -m compileall -q sxrt tests && python3 -m pytest -v`.
- Verify licenses and record attribution in [RESEARCH.md](RESEARCH.md) before referencing external specifications or libraries.
