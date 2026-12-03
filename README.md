# Security and Access Management

**Component 75** of the Global Financial Intelligence & Quantitative Trading Platform. Version 0.1.0 is a standalone, locally runnable identity and scoped-access API with tests and reproducible validation.

## Implemented

- One-time administrator bootstrap; user creation and account enable/disable.
- Argon2id password hashes, password changes, and current-session logout.
- Random bearer sessions stored as SHA-256 verifiers; absolute and idle expiry.
- Roles with exact secret-name or wildcard grants; denied access by default.
- Immediate session revocation after password, role, grant, or account-state changes.
- Encrypted secret write/read/delete with integrity and secret-name binding checks.
- Persisted security events, login throttling, private local files, bounded request bodies, and redacted errors.
- JSON API contract at `/openapi.json`; synthetic smoke test and benchmark scripts.

This is a **single-host local component**, with no external component dependencies. SSO/OIDC, MFA, distributed operation, managed keys, automatic key rotation, and production deployment are outside version 0.1. See [security limits](SECURITY.md).

## Start locally

Requires Python 3.12+ on a POSIX system and [uv](https://docs.astral.sh/uv/). Verified locally on Python 3.12.12/macOS arm64; CI also checks Linux with Python 3.12 and 3.13.

```sh
uv sync --locked
uv run platform-iam init --username admin
uv run platform-iam serve
```

Initialization asks for a 15–128 character password twice without echoing it. It creates `.local/iam.db` and `.local/iam.key` with private permissions. The server listens only on `127.0.0.1:8075`. No server is left running by tests. Keep the encryption key safe and separate from any exported database backup. There is no default password or automatic credential recovery.

To run a complete temporary demonstration without creating a persistent account:

```sh
uv run python scripts/smoke.py
```

It starts a real loopback server with synthetic credentials, checks authentication and an encrypted secret round-trip, logs out, verifies revocation, stops the server, and removes its temporary data. It never prints the credentials or bearer token.

## Configuration

| Environment variable | Default | Meaning |
| --- | --- | --- |
| `IAM_DATABASE` | `.local/iam.db` | SQLite database file; private parent directory required |
| `IAM_KEY_FILE` | `.local/iam.key` | Existing Fernet key; generated only by initialization |
| `IAM_SESSION_SECONDS` | `3600` | Absolute session lifetime |
| `IAM_IDLE_SECONDS` | `900` | Idle session timeout |
| `IAM_LOGIN_ATTEMPTS` | `5` | Failed logins allowed in each username window |
| `IAM_LOGIN_WINDOW_SECONDS` | `300` | Failure counter window and maximum lockout |

Use `platform-iam serve --port 8075` to choose a loopback port. Both data directory and key directory must be private when initialized. Secret values are limited to 4096 characters; total HTTP request body size is limited to 16 KiB. Choose non-sensitive secret names because names appear in request paths and security events.

## API use

`POST /v1/sessions` accepts JSON `username` and `password` and returns an `access_token` once. Send it as `Authorization: Bearer <token>` on protected requests. Do not put passwords or tokens in URLs, shell history, screenshots, or committed example files. The programmatic smoke script demonstrates safe in-memory use.

Secret access requires a role grant such as `{"action":"secrets:read","resource":"market-feed"}`. A reader of `market-feed` cannot read any other secret or modify it. `resource: "*"` grants that action across all secret names. Management actions use global scope. Role managers can delegate powerful grants and must be trusted administrators.

See [specification and endpoint table](docs/SPECIFICATION.md), [architecture](docs/ARCHITECTURE.md), [research and decisions](docs/RESEARCH.md), and [validation evidence](docs/TEST_REPORT.md).

## Verify

```sh
uv sync --locked
uv run ruff check .
uv run ruff format --check .
uv run pytest -q --cov=platform_iam --cov-report=term-missing --cov-fail-under=95
uv run python scripts/smoke.py
uv run python scripts/benchmark.py
uv run pip-audit --skip-editable
uv build
```

Benchmarks use in-process HTTP requests, temporary SQLite, and synthetic data. They establish a small local baseline, not production capacity. Tests exercise actual Argon2 and Fernet, a temporary real database, and a controllable clock for expiry tests. No production data, external source, model, or trading system is needed.

Shared platform context: https://github.com/iamdpsingh/financial-platform-context

## Owner and license

Owned and maintained by **Dhruv Pratap Singh**.

- [GitHub](https://github.com/iamdpsingh)
- [LinkedIn](https://in.linkedin.com/in/dhruvpratapsingh30)
- [Portfolio](https://iamdpsingh.vercel.app/)

Licensed under the [MIT License](LICENSE). Owner and profile details are informational attribution, not extra license conditions. Third-party dependencies retain their own licenses.
