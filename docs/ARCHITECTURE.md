# Architecture and operations

## Components

`cli.py` handles one-time local bootstrap and loopback serving. `config.py` validates explicit settings. `api.py` owns strict JSON models, endpoint authorization, and redacted errors. `middleware.py` bounds request bodies before JSON parsing. `store.py` owns SQLite transactions, password/session primitives, encryption, and security-event persistence.

FastAPI exposes a JSON API. SQLite stores users, role assignments, grants, session verifiers, throttle counters, encrypted secrets, security events, and a key check. The encryption key is a separate 0600 file. All data files are excluded from Git. Standard libraries and established cryptographic libraries are used; no custom cryptographic algorithms are implemented.

## Transaction and concurrency model

Each protected request opens a connection, starts `BEGIN IMMEDIATE`, checks the current session and grants, performs its operation, records security events where specified, and commits. This deliberately serializes access so policy revocation and a protected operation cannot race through an unchecked authorization gap. Connections are always closed. SQLite waits up to ten seconds on locks; database operational failures yield a generic 503.

The same single-host serialization limits throughput. It is a correctness-oriented local baseline. It is not a multi-region or high-availability service. Retrying clients must understand that an ambiguous network failure can occur after a commit; there are no client idempotency keys in 0.1.

## Passwords, sessions, and throttling

Passwords use Argon2id with 19 MiB, two iterations, and one lane. Passwords are 15–128 characters. Unknown-user login attempts verify a dummy Argon2 hash. Parameters are explicit and recorded; login rehashes an older stored hash when needed.

Sessions use 32 cryptographically random bytes encoded as a 43-character URL-safe bearer token. Only its SHA-256 digest is stored. Idle and absolute expiration use server time, not client input. Defaults are 15 minutes idle and one hour absolute. Policy and password changes revoke sessions rather than trying to refresh stale privileges.

Failed logins have a persistent fixed window per submitted username. The first five failures return 401 and subsequent attempts return 429 until the five-minute window expires. Successful login clears failures. This is not distributed bot protection or IP-level throttling. Attackers can deliberately lock out a known username or vary usernames; an exposed deployment would need edge controls and stronger account recovery design.

## Encryption and recovery

Fernet supplies authenticated symmetric encryption. Each payload contains its secret name and value. Its metadata includes a visible encryption timestamp, and secret names remain plaintext. A startup sentinel detects the wrong key. Secret values are decrypted only for an authorized read.

Back up a consistent database and its original key through a trusted, encrypted mechanism. Stop the service before a simple file-copy backup, or use SQLite's backup API for a consistent database snapshot. Store the key separately from the database export and preserve 0700 directories/0600 files. Restore both before starting; verify health, authentication, and a known synthetic secret. Losing the key makes secrets unrecoverable. A stolen database plus key compromises all values. Key rotation and automatic backup tooling are not implemented.

Bootstrap is one-time only, not a password-reset mechanism. There is no recovery credential or unauthenticated reset API. An operational password-reset/recovery design is required before deployment.

## Limits and pending work

Security metadata and password hashes are not encrypted by this application. It does not zeroize Python memory, guarantee secure deletion from SQLite pages/backups, provide a hardware key boundary, sign audit events, or detect a database administrator forging grants or sessions. Local security events are not component 76's eventual tamper-evident audit system.

The server listens on loopback without TLS for local development. There is no web frontend, cookie session, CORS allowlist, proxy trust, live-trading permission, production deployment, database migration framework, or external component integration in version 0.1. Schema changes require a deliberate migration plan.
