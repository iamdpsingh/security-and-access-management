# Component 75 — Security and Access Management

This repository contains only component 75 of the 78-component financial platform. Shared context is in the sibling `../financial-platform-context/` checkout, with canonical remote https://github.com/iamdpsingh/financial-platform-context.

Read README.md, docs/SPECIFICATION.md, docs/ARCHITECTURE.md, SECURITY.md, and the shared master scope and decisions before changing behavior. The shared-context reference for initial work is `021eea770d074aa55c235e849c2412b67705e233`.

Keep authentication, authorization, and mutation in the same transaction. Reject by default. Never log raw credentials, tokens, encryption keys, or secret values. Do not weaken password hashing to speed tests. Keep test credentials synthetic and temporary. Never check in a live database or encryption key.

Run `uv sync --locked`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run pytest --cov=platform_iam --cov-fail-under=95`, and `uv run python scripts/smoke.py` after relevant changes. Rerun benchmarks when behavior or dependencies change. Record actual evidence and limits. Update the central registry and progress when completing a release.

Version 0.1 is a local single-host implementation. Do not claim production identity-provider readiness or deploy publicly as part of routine work.

This source repository must be public and MIT licensed. Preserve Dhruv Pratap Singh’s owner attribution and verified profile links in LICENSE and README.md. Follow the sibling context repository’s PUBLICATION_POLICY.md. Public source code does not authorize exposing the running service.
