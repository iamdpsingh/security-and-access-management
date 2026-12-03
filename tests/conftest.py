from dataclasses import dataclass

import pytest
from fastapi.testclient import TestClient

from platform_iam.api import create_app
from platform_iam.cli import initialize
from platform_iam.config import Settings

ADMIN_PASSWORD = "test-only-admin-passphrase"
USER_PASSWORD = "test-only-user-passphrase"


@dataclass
class Clock:
    now: float = 1_800_000_000.0

    def __call__(self):
        return self.now


@pytest.fixture
def env(tmp_path):
    settings = Settings(tmp_path / "iam.db", tmp_path / "iam.key")
    initialize(settings, "admin", ADMIN_PASSWORD)
    clock = Clock()
    app = create_app(settings, clock=clock)
    with TestClient(app) as client:
        token = client.post(
            "/v1/sessions", json={"username": "admin", "password": ADMIN_PASSWORD}
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        yield settings, clock, app, client, headers


def login(client, username="alice", password=USER_PASSWORD):
    response = client.post("/v1/sessions", json={"username": username, "password": password})
    assert response.status_code == 201, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def user(client, admin, username="alice", roles=None):
    response = client.post(
        "/v1/users",
        headers=admin,
        json={"username": username, "password": USER_PASSWORD, "roles": roles or []},
    )
    assert response.status_code == 201, response.text
    return login(client, username)


def role(client, admin, name="reader", grants=None):
    response = client.post("/v1/roles", headers=admin, json={"name": name, "grants": grants or []})
    assert response.status_code == 201, response.text
