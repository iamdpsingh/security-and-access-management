# Component 75 specification — version 0.1

## Scope and acceptance

Provide a runnable local service that authenticates users, enforces role and resource permissions on its protected operations, and stores secrets encrypted at rest. User lifecycle, policy changes, and restart behavior must preserve authorization. Each operation below must satisfy the common security behavior and its applicable tests.

Acceptance requires the automated suite to pass, at least 95% statement coverage, lint and formatting checks, a real CLI/server smoke test, a dependency advisory check, package build, and recorded local benchmark results. Benchmarks use preselected p95 budgets of 1000 ms for login, 250 ms for sequential secret reads, and 1000 ms at four concurrent readers. These generous regression budgets apply only to the included small workload and are not platform SLOs.

## Endpoints

| Method and path | Required access | Result |
| --- | --- | --- |
| `GET /health` | Public | Basic process/database health, no identities |
| `GET /openapi.json` | Public | API schemas, no stored values |
| `POST /v1/sessions` | Valid username/password | 201; bearer token and absolute lifetime |
| `DELETE /v1/sessions/current` | Current session | 204; revoke that session |
| `GET /v1/me` | Current session | Username, active state, roles |
| `PUT /v1/me/password` | Session and current password | 204; password change revokes all user sessions |
| `GET /v1/actions` | Current session | Supported action vocabulary |
| `GET /v1/users` | `users:manage` | Account summaries without password hashes |
| `POST /v1/users` | `users:manage`; also `roles:manage` when assigning roles | 201; create account |
| `PATCH /v1/users/{username}/status` | `users:manage` | 204; state change and session revocation |
| `PUT /v1/users/{username}/roles` | `roles:manage` | 204; replace roles and revoke sessions |
| `GET /v1/roles` | `roles:manage` | Roles and current grants |
| `POST /v1/roles` | `roles:manage` | 201; create role and grants |
| `PUT /v1/roles/{role}/grants` | `roles:manage` | 204; replace grants and revoke affected sessions |
| `PUT /v1/secrets/{name}` | `secrets:write` on name | 204; encrypted create or replacement |
| `GET /v1/secrets/{name}` | `secrets:read` on name | Plaintext value only for authorized client |
| `DELETE /v1/secrets/{name}` | `secrets:delete` on name | 204; delete current record |
| `GET /v1/audit?after=0&limit=100` | `audit:read` | Security events; limit 1–1000 |

Bodies are documented by the generated OpenAPI schema. Unknown fields are rejected. Usernames/role names are lowercase ASCII identifiers, 3–64 characters. Secret names are explicit ASCII identifiers, 1–128 characters, without slash or wildcard. Passwords are not trimmed or transformed.

401 indicates missing/invalid/expired authentication; 403 indicates denied permission; 404 indicates an authorized lookup found no resource; 409 indicates a duplicate or protected administrative transition; 413 indicates an oversized body; 422 indicates an invalid body/path/query; 429 indicates a throttled login; 503 indicates unavailable storage or failed secret integrity. Invalid-login responses do not distinguish nonexistent users, wrong passwords, and disabled accounts. All normal API responses disable caching.

## Policy and lifecycle invariants

- Supported grants are explicit actions, not arbitrary executable expressions. A match needs the action plus either the exact secret name or `*`.
- Resource names do not establish ownership. Cross-user isolation comes from scoped role grants; administrators can access all secrets by design.
- No roles means no administrative or secret access. An ordinary authenticated user can inspect self, change own password, inspect action vocabulary, and log out.
- The reserved administrator role is immutable and grants all currently supported actions. The last active administrator cannot be disabled or stripped of that role.
- `users:manage` and `roles:manage` are trusted administration permissions; role managers can grant themselves or others administrator capabilities. This is explicit delegated authority, not tenant isolation.
- Sessions are checked against current account state and deadlines inside the same serialized transaction as authorization and mutation.
- Password/role/grant/account-state changes invalidate affected sessions. Re-enabling an account does not resurrect revoked sessions. Logout revokes only its own session.
- A successful operation must commit together with its security event. Rejected authentication/authorization records commit only rejection events and authentication bookkeeping; failed business operations roll back.
- Secret ciphertext includes the secret name inside the authenticated encrypted payload. Moving ciphertext between records is detected. The correct encryption key is checked at startup.

## Integration contract and boundaries

Versioned HTTP endpoints and their OpenAPI schema are the current contract. Consumers must keep bearer tokens private, handle 401/403/429/503 explicitly, and never cache plaintext secret responses. No external component is required at runtime for this version. Security events are local records; exporting them to component 76 and telemetry to component 77 is future integration work, not an existing dependency.

This version authorizes its own IAM/secret operations. Arbitrary actions for future components, federated identity, service-to-service credentials, multi-tenant policies, and a central policy decision API require a subsequent contract/design task. It is not an OAuth/OIDC implementation.
