"""Exercise the real CLI server over loopback with temporary synthetic credentials."""

import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

from platform_iam.cli import initialize
from platform_iam.config import Settings


def main():
    executable = shutil.which("platform-iam")
    assert executable
    with tempfile.TemporaryDirectory(prefix="iam-smoke-") as directory:
        root = Path(directory)
        settings = Settings(root / "iam.db", root / "iam.key")
        password = secrets.token_urlsafe(32)
        initialize(settings, "admin", password)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        env = {
            **os.environ,
            "IAM_DATABASE": str(settings.database),
            "IAM_KEY_FILE": str(settings.key_file),
        }
        opener = build_opener(ProxyHandler({}))

        def request(method, path, data=None, token=None):
            headers = {"Content-Type": "application/json"}
            if token:
                headers["Authorization"] = f"Bearer {token}"
            req = Request(
                f"http://127.0.0.1:{port}{path}",
                data=json.dumps(data).encode() if data is not None else None,
                headers=headers,
                method=method,
            )
            try:
                response = opener.open(req, timeout=2)  # noqa: S310 — URL is fixed loopback
            except HTTPError as exc:
                response = exc
            with response:
                raw = response.read()
                return response.status, json.loads(raw) if raw else None

        # Executable was resolved from this project's activated environment; no shell interpolation.
        with subprocess.Popen(  # noqa: S603 — trusted installed project CLI, no shell
            [executable, "serve", "--port", str(port)],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as process:  # noqa: S603
            try:
                for _ in range(100):
                    if process.poll() is not None:
                        raise RuntimeError("CLI server exited before becoming ready")
                    try:
                        if request("GET", "/health")[0] == 200:
                            break
                    except (URLError, TimeoutError):
                        time.sleep(0.05)
                else:
                    raise RuntimeError("CLI server did not become ready")
                assert request("GET", "/v1/me")[0] == 401
                code, body = request(
                    "POST", "/v1/sessions", {"username": "admin", "password": password}
                )
                assert code == 201
                token = body["access_token"]
                assert (
                    request("PUT", "/v1/secrets/demo", {"value": "synthetic-demo-value"}, token)[0]
                    == 204
                )
                assert request("GET", "/v1/secrets/demo", token=token) == (
                    200,
                    {"name": "demo", "value": "synthetic-demo-value"},
                )
                assert request("DELETE", "/v1/sessions/current", token=token)[0] == 204
                assert request("GET", "/v1/me", token=token)[0] == 401
                print(
                    "PASS: real CLI startup, health, denied access, login, encrypted secret round-trip, logout, revoked session"
                )
            finally:
                process.terminate()
                process.wait(timeout=10)


if __name__ == "__main__":
    main()
