# Component 75 — requested retest

Date: 2026-12-03 (Asia/Kolkata).

Tested source: `696093d265ac740f3038e6057f618bdad3142aed`.

Fresh local verification completed before starting component 76:

- `uv sync --locked`: passed.
- `uv run ruff check .`: passed ([output](lint.txt)).
- `uv run ruff format --check .`: passed ([output](format.txt)).
- `uv run pytest -q --cov=platform_iam --cov-report=term-missing --cov-fail-under=95`: **79 passed**, no warnings, **98.14% statement coverage** ([output](tests.txt)).
- `uv run python scripts/smoke.py`: real CLI/server smoke test passed ([output](smoke.txt)).
- `uv run python scripts/benchmark.py`: all predeclared local budgets passed ([measurements](benchmark.json)).
- `uv run pip-audit --skip-editable --format=json`: no known third-party dependency vulnerabilities reported ([result](dependency-audit.json)). The editable application is not audited by this scan.
- `uv build`: wheel and source distribution built ([output](build.txt)).

No application source changes were needed. Tests use synthetic data, a temporary real database, real password hashing/encryption, and controlled clocks for expiry. Benchmark results are local in-process regression measurements, not production capacity claims. The original specification and SECURITY.md limits still apply.
