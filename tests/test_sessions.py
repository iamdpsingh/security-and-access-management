from contextlib import closing

import pytest
from conftest import ADMIN_PASSWORD, USER_PASSWORD, login, user
from fastapi.testclient import TestClient

from platform_iam.api import create_app
from platform_iam.store import PASSWORDS


def test_hashes_and_tokens_are_not_stored_in_plaintext(env):
    _, _, app, client, admin = env
    user(client, admin)
    with closing(app.state.store.connect()) as db:
        encoded = db.execute("SELECT password_hash FROM users WHERE username='admin'").fetchone()[0]
        assert encoded.startswith("$argon2id$v=19$m=19456,t=2,p=1$")
        assert PASSWORDS.verify(encoded, ADMIN_PASSWORD)
        sessions = [row[0] for row in db.execute("SELECT token_hash FROM sessions")]
        assert all(len(token) == 64 for token in sessions)
        assert admin["Authorization"].split()[1] not in sessions
    raw = env[0].database.read_bytes()
    assert ADMIN_PASSWORD.encode() not in raw
    assert USER_PASSWORD.encode() not in raw
    assert admin["Authorization"].split()[1].encode() not in raw


def test_logout_revokes_current_session_only(env):
    client, admin = env[3:]
    alice = user(client, admin)
    second = login(client)
    assert client.delete("/v1/sessions/current", headers=alice).status_code == 204
    assert client.get("/v1/me", headers=alice).status_code == 401
    assert client.get("/v1/me", headers=second).status_code == 200


def test_idle_expiration_exact_boundary(env):
    settings, clock, _, client, admin = env
    clock.now += settings.idle_seconds
    assert client.get("/v1/me", headers=admin).status_code == 401


def test_activity_does_not_extend_absolute_expiration(env):
    settings, clock, _, client, admin = env
    for _ in range(7):
        clock.now += 450
        assert client.get("/v1/me", headers=admin).status_code == 200
    clock.now += 450
    assert client.get("/v1/me", headers=admin).status_code == 401
    assert clock.now == 1_800_000_000 + settings.session_seconds


def test_session_not_accepted_after_database_revocation(env):
    _, _, app, client, admin = env
    with app.state.store.transaction() as db:
        db.execute("DELETE FROM sessions")
    assert client.get("/v1/me", headers=admin).status_code == 401


@pytest.mark.parametrize("header", ["", "Basic abc", "Bearer fake", "Bearer " + "x" * 43])
def test_malformed_or_forged_credentials(env, header):
    response = env[3].get("/v1/me", headers={"Authorization": header})
    assert response.status_code == 401
    assert "WWW-Authenticate" in response.headers


def test_password_change_revokes_every_session_and_old_password(env):
    client, admin = env[3:]
    alice = user(client, admin)
    second = login(client)
    new_password = "new-test-only-passphrase"
    result = client.put(
        "/v1/me/password",
        headers=alice,
        json={"current_password": USER_PASSWORD, "new_password": new_password},
    )
    assert result.status_code == 204
    for headers in [alice, second]:
        assert client.get("/v1/me", headers=headers).status_code == 401
    assert (
        client.post(
            "/v1/sessions", json={"username": "alice", "password": USER_PASSWORD}
        ).status_code
        == 401
    )
    assert client.get("/v1/me", headers=login(client, password=new_password)).status_code == 200


def test_wrong_current_password_does_not_change_credentials(env):
    client, admin = env[3:]
    alice = user(client, admin)
    assert (
        client.put(
            "/v1/me/password",
            headers=alice,
            json={"current_password": "wrong", "new_password": ADMIN_PASSWORD},
        ).status_code
        == 401
    )
    assert client.get("/v1/me", headers=login(client)).status_code == 200


@pytest.mark.parametrize("username", ["admin", "unknown"])
def test_login_throttle_persists_restart_and_expires(env, username):
    settings, clock, _, client, _ = env
    for _ in range(settings.login_attempts):
        response = client.post("/v1/sessions", json={"username": username, "password": "wrong"})
        assert response.status_code == 401
        assert response.json() == {"detail": "Invalid credentials"}
    with TestClient(create_app(settings, clock=clock)) as restarted:
        response = restarted.post(
            "/v1/sessions", json={"username": username, "password": ADMIN_PASSWORD}
        )
        assert response.status_code == 429
        assert int(response.headers["retry-after"]) > 0
        clock.now += settings.login_window_seconds
        response = restarted.post(
            "/v1/sessions", json={"username": username, "password": ADMIN_PASSWORD}
        )
        assert response.status_code == (201 if username == "admin" else 401)


def test_successful_login_clears_failed_attempt_counter(env):
    settings, _, _, client, _ = env
    bad = {"username": "admin", "password": "wrong"}
    for _ in range(settings.login_attempts - 1):
        assert client.post("/v1/sessions", json=bad).status_code == 401
    login(client, "admin", ADMIN_PASSWORD)
    for _ in range(settings.login_attempts):
        assert client.post("/v1/sessions", json=bad).status_code == 401
