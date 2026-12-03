# Security scope and limitations

This component handles synthetic data in local development by default. It is not approved for public deployment or production financial credentials.

## Threat model

Covered: an unauthenticated API caller; an authenticated user without a grant; stale or revoked credentials; malformed requests; accidental credential disclosure in response validation/logging; read-only database disclosure without the encryption key; corrupted or substituted secret ciphertext; crashes and concurrent operations within a trusted single host.

Trusted: the host administrator, server process, encryption key reader, deployment environment, clock, and administrators delegated `roles:manage` or `users:manage`. Host compromise, database writes by an attacker, memory inspection, malicious administrators, and denial of service through an exposed network exceed this model. Read-only database disclosure still reveals usernames, password hashes, grants, secret names, and event metadata.

## Operating rules

- Use only loopback serving until an independent deployment review establishes TLS, proxy timeouts/body limits, network access controls, monitoring, backup, and resource limits.
- Do not put secret values in names, paths, query strings, command arguments, logs, test reports, or source control.
- The only intended plaintext secret output is an explicitly authorized read response. Login similarly returns the bearer credential to its caller once. Both require confidential transport for any remote use.
- Keep data directories 0700 and files 0600. Preserve the original encryption key. Never regenerate a key to make a failed restore start.
- Treat role-management and user-management grants as privileged administrative authority. The local role model is not a multi-tenant isolation guarantee.
- Review dependencies with `uv run pip-audit --skip-editable` after lockfile changes. No advisory scan certifies application security.

## Out of scope for 0.1

MFA, SSO/OIDC, compromised-password screening, device/risk-based reauthentication, password recovery, service identities, managed key custody/rotation, encrypted backups, account-level recovery from lockouts, global/IP/distributed rate limits, distributed deployment, tamper-evident audit export, retention/compaction jobs, schema migrations, and production availability/SLO commitments.

Security event history and inactive accounts are retained; there is no destructive account deletion API. Session and throttle cleanup occurs on login, not a background retention service. Secret deletion removes the logical record, not every historical page or backup copy.

If an issue is discovered, record a private finding through the repository owner's established private channel. Do not publish credentials or exploit details in a public issue. No external communication is performed by this component's tests.
