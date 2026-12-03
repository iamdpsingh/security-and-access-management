# Component 75 — validation report

Date: 2026-12-03 (Asia/Kolkata). Release scope: local standalone version 0.1.0; no production deployment or external component integration.

## Tested source

Local verification used application source commit `a9f4f19` (see full commit below). The following CI configuration change does not change application source. The checked-in commands, raw outputs, lockfile, and benchmark script make the checks reproducible. The GitHub workflow verifies the published commit independently on Linux/Python 3.12 and 3.13; this local report does not claim a remote workflow outcome.

Full local source commit: `a9f4f1945f08984ec87ebb471dc630d178d6ecfb`

## Automated tests

Command: `uv run --locked pytest -q --cov=platform_iam --cov-report=term-missing --cov-fail-under=95`

Result: **79 passed**, no warnings; **98.14% statement coverage**, with the predeclared 95% minimum met. See [raw output](test-results.txt).

Coverage includes:

- Authentication required on every protected endpoint and default-deny access for unprivileged users.
- Exact versus wildcard resource grants; cross-user secret isolation; no read-to-write privilege escalation.
- Privileged role delegation, immutable administrator grants, and last-active-administrator protection.
- Server-side idle and absolute expiry, forged tokens, logout, password changes, account disable/enable, and session revocation on policy changes.
- Persistent per-username throttling, generic invalid-login errors, and restart preservation of counters and sessions.
- Real Argon2 hashes, hashed session storage, encrypted secret records, tamper rejection, ciphertext/name binding, wrong-key startup rejection, and no silent key replacement.
- Strict and redacted validation, oversized and chunked request rejection, private file permissions, and symlink rejection.
- Transaction rollback, concurrent writes, restart persistence, audit pagination/redaction, and generic storage-error handling.
- Local initialization and command-line password-error redaction.

Remaining uncovered lines are documented by the raw coverage report; statement coverage does not prove absence of security defects.

## Real executable/server check

Command: `uv run --locked python scripts/smoke.py`

Passed startup through the installed CLI on a real loopback socket, health, unauthenticated denial, login, encrypted secret round-trip, logout, and rejection of the revoked token. See [raw output](smoke-results.txt). Temporary synthetic credentials and storage were removed and the server was terminated.

## Static checks and package build

- `uv run --locked ruff check .`: passed ([output](lint-results.txt)).
- `uv run --locked ruff format --check .`: passed ([output](format-results.txt)).
- `uv build`: source distribution and wheel built ([output](build-results.txt)).
- Locked dependencies: `uv.lock`; no runtime files or real credentials are committed.

## Dependency advisory check

Command: `uv run --locked pip-audit --skip-editable --format=json --output=docs/dependency-audit.json`

Result: zero known vulnerabilities reported in the scanned third-party packages. The local editable application is excluded; the advisory scan does not audit application logic. See [machine-readable result](dependency-audit.json).

The initial scan flagged cryptography 48.0.1. Its constraint was updated and the lockfile now selects 51.0.0, then the scan and application checks were rerun. No vulnerability suppressions were added.

## Local performance check

Command: `uv run python scripts/benchmark.py`

Environment: Python 3.12.12, Darwin 27.0.0, arm64. Synthetic temporary SQLite data; actual password hashing and secret encryption. In-process TestClient measurements include request handling and database work, excluding socket/TLS/proxy overhead. Ten successful logins and 200 secret reads were measured.

| Workload | Requests | Median ms | p95 ms | Predeclared p95 budget ms | Result |
| --- | --- | --- | --- | --- | --- |
| Login | 10 | 12.804 | 14.039 | 1000 | Passed |
| Sequential authorized secret reads | 100 | 1.154 | 1.359 | 250 | Passed |
| Authorized secret reads, 4 workers | 100 | 1.793 | 10.931 | 1000 | Passed |

See [raw measurements and environment](benchmark.json). p95 uses the empirical sorted sample as implemented in the script; the ten-login sample is small. These are local smoke regression budgets, not production SLOs, capacity limits, or financial-system latency claims.

## Limitations and completion boundary

Completed means the version 0.1 requirements in [SPECIFICATION.md](SPECIFICATION.md) have been implemented and locally verified. [SECURITY.md](../SECURITY.md) and [ARCHITECTURE.md](ARCHITECTURE.md) describe the trusted-host boundary, administrator authority, missing MFA/SSO/recovery/managed keys/distributed controls, and operational limitations. No external component integration, production hardening certification, penetration test, live financial access, or public deployment has been performed.
