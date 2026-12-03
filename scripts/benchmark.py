"""Small reproducible in-process baseline; not a network or production load test."""

import json
import platform
import secrets
import statistics
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi.testclient import TestClient

from platform_iam.api import create_app
from platform_iam.cli import initialize
from platform_iam.config import Settings


def summary(samples, budget):
    ordered = sorted(samples)
    p95 = ordered[max(0, int(len(ordered) * 0.95) - 1)]
    return {
        "requests": len(samples),
        "median_ms": round(statistics.median(samples), 3),
        "p95_ms": round(p95, 3),
        "p95_budget_ms": budget,
        "passed": p95 < budget,
    }


def main():
    with tempfile.TemporaryDirectory(prefix="iam-benchmark-") as directory:
        root = Path(directory)
        settings = Settings(root / "iam.db", root / "iam.key")
        password = secrets.token_urlsafe(32)
        initialize(settings, "admin", password)
        with TestClient(create_app(settings)) as client:
            logins = []
            for _ in range(10):
                start = time.perf_counter()
                response = client.post(
                    "/v1/sessions", json={"username": "admin", "password": password}
                )
                assert response.status_code == 201
                logins.append((time.perf_counter() - start) * 1000)
            headers = {"Authorization": f"Bearer {response.json()['access_token']}"}
            assert (
                client.put(
                    "/v1/secrets/source", headers=headers, json={"value": "synthetic-only"}
                ).status_code
                == 204
            )

            def read(_):
                start = time.perf_counter()
                result = client.get("/v1/secrets/source", headers=headers)
                assert result.status_code == 200 and result.json()["value"] == "synthetic-only"
                return (time.perf_counter() - start) * 1000

            sequential = [read(i) for i in range(100)]
            with ThreadPoolExecutor(max_workers=4) as pool:
                concurrent = list(pool.map(read, range(100)))
        result = {
            "environment": {
                "python": platform.python_version(),
                "system": platform.system(),
                "release": platform.release(),
                "architecture": platform.machine(),
            },
            "scope": "in-process TestClient; temporary local SQLite; synthetic data; Argon2id m=19456,t=2,p=1; 10 logins and 200 authorized secret reads",
            "login": summary(logins, 1000),
            "secret_read_sequential": summary(sequential, 250),
            "secret_read_concurrency_4": summary(concurrent, 1000),
        }
        print(json.dumps(result, indent=2))
        if not all(
            result[k]["passed"]
            for k in ["login", "secret_read_sequential", "secret_read_concurrency_4"]
        ):
            raise SystemExit("Local smoke performance budget exceeded")


if __name__ == "__main__":
    main()
