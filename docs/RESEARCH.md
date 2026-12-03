# Research and implementation decisions

Reviewed 2026-12-03. These sources support component-level decisions; they do not select the technology stack for the remaining 77 components.

| Primary reference | Finding used | Component decision |
| --- | --- | --- |
| [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) | Recommends Argon2id and publishes minimum parameter combinations | Use argon2-cffi at m=19456 KiB, t=2, p=1; measure actual latency |
| [argon2-cffi usage](https://argon2-cffi.readthedocs.io/en/stable/howto.html) | High-level hash/verify and rehash support | Use library hashing and verification rather than handwritten password crypto |
| [OWASP Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) | Random session identifiers, server-enforced timeouts, revocation, and session-store protection | Use opaque random bearer tokens, hashed storage, idle/absolute expiry, and explicit revocation |
| [OWASP Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) | Deny by default and validate authorization for each request | Exact resource-scoped role grants, checked transactionally on every protected operation |
| [Fernet documentation](https://cryptography.io/en/latest/fernet/) | Authenticated symmetric encryption; keys must remain secret and available | Use Fernet for limited-size secret payloads and bind their names in encrypted content |
| [cryptography changelog](https://cryptography.io/en/latest/changelog/) | Releases 49/50 fix advisories in older versions | Replace the initially selected 48.0.1 after the audit; lock tested release 51.0.0 |

## Alternatives and tradeoffs

- An external identity provider (OIDC/SSO with MFA) is a stronger production direction than building a new internet-facing identity system. This component begins with a local identity store to make its full lifecycle independently runnable and testable. It makes no protocol compliance claim.
- JWTs would avoid a database read for basic verification but complicate immediate revocation and stale grants. Opaque tokens with a server-side store fit this version's correctness and restart requirements.
- A managed secret store/KMS offers stronger key operations and rotation. A separate private Fernet key file is sufficient only for the documented trusted-host/local boundary. It keeps tests independent of a cloud account.
- SQLite gives a small, persistent, transactional standalone system. Serializing policy checks with mutations is simpler to reason about than a distributed policy cache. It trades throughput and availability for a clear initial consistency model.
- Python/FastAPI provides strict input models and an inspectable HTTP contract. No framework-generated login endpoint or OAuth claim is assumed.

No financial dataset, model API, vendor credentials, or paid infrastructure is needed. Runtime library licenses are available in the locked packages' distributions; no third-party source was copied into this repository. The user subsequently authorized MIT licensing with owner attribution; see LICENSE and README.md. Third-party packages retain their own licenses.
