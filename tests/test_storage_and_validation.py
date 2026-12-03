import os
import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest
from conftest import ADMIN_PASSWORD, user
from cryptography.fernet import Fernet

from platform_iam.cli import initialize, main
from platform_iam.config import Settings
from platform_iam.store import Store


def test_secret_ciphertext_and_tamper_failure(env):
    _, _, app, client, admin = env
    value = "synthetic-secret-not-a-real-key"
    assert client.put("/v1/secrets/source", headers=admin, json={"value": value}).status_code == 204
    with app.state.store.transaction() as db:
        ciphertext = db.execute("SELECT ciphertext FROM secrets").fetchone()[0]
        assert value.encode() not in ciphertext
        assert value.encode() not in env[0].database.read_bytes()
        db.execute("UPDATE secrets SET ciphertext=?", (b"corrupt",))
    response = client.get("/v1/secrets/source", headers=admin)
    assert response.status_code == 503
    assert response.json() == {"detail": "Secret integrity check failed"}
    assert value not in response.text


def test_encrypted_values_are_bound_to_secret_names(env):
    _, _, app, client, admin = env
    for name in ["first", "second"]:
        client.put(f"/v1/secrets/{name}", headers=admin, json={"value": name})
    with app.state.store.transaction() as db:
        first = db.execute("SELECT ciphertext FROM secrets WHERE name='first'").fetchone()[0]
        db.execute("UPDATE secrets SET ciphertext=? WHERE name='second'", (first,))
    assert client.get("/v1/secrets/second", headers=admin).status_code == 503
    assert client.get("/v1/secrets/first", headers=admin).json()["value"] == "first"


def test_wrong_key_is_rejected_at_startup(env):
    settings = env[0]
    other = settings.key_file.with_name("other.key")
    other.write_bytes(Fernet.generate_key())
    other.chmod(0o600)
    with pytest.raises(ValueError, match="does not match"):
        Store(replace(settings, key_file=other))


def test_key_missing_does_not_silently_replace_existing_database(env):
    settings = env[0]
    settings.key_file.unlink()
    with pytest.raises(ValueError, match="original key"):
        initialize(settings, "another", ADMIN_PASSWORD)
    assert not settings.key_file.exists()
    with pytest.raises(ValueError, match="Initialize"):
        Store(settings)


def test_bootstrap_cannot_run_again(env):
    with pytest.raises(ValueError, match="empty"):
        initialize(env[0], "another", ADMIN_PASSWORD)
    assert [u["username"] for u in env[3].get("/v1/users", headers=env[4]).json()] == ["admin"]


@pytest.mark.parametrize("which", ["key", "database", "directory"])
def test_insecure_file_permissions_are_rejected(env, which):
    settings = env[0]
    path = {
        "key": settings.key_file,
        "database": settings.database,
        "directory": settings.database.parent,
    }[which]
    old = path.stat().st_mode & 0o777
    try:
        path.chmod(0o755 if which == "directory" else 0o644)
        with pytest.raises(ValueError, match="mode"):
            Store(settings)
    finally:
        path.chmod(old)


@pytest.mark.parametrize("which", ["key", "database"])
def test_symlink_data_files_are_rejected(env, which):
    settings = env[0]
    path = settings.key_file if which == "key" else settings.database
    moved = path.with_name(path.name + ".original")
    path.rename(moved)
    path.symlink_to(moved)
    with pytest.raises(ValueError):
        Store(settings)


def test_failed_transaction_rolls_back_business_writes(env):
    store = env[2].state.store
    with pytest.raises(RuntimeError):
        with store.transaction() as db:
            db.execute("INSERT INTO roles VALUES ('temporary')")
            raise RuntimeError("simulated failure")
    with closing(store.connect()) as db:
        assert not db.execute("SELECT 1 FROM roles WHERE name='temporary'").fetchone()


@pytest.mark.parametrize(
    "path,payload",
    [
        ("/v1/users", {"username": "bob", "password": "short"}),
        ("/v1/users", {"username": "bob", "password": "x" * 129}),
        ("/v1/users", {"username": "bob", "password": ADMIN_PASSWORD, "active": True}),
        ("/v1/roles", {"name": "bad-role", "grants": [{"action": "unknown"}]}),
        (
            "/v1/roles",
            {"name": "bad-role", "grants": [{"action": "users:manage", "resource": "specific"}]},
        ),
        ("/v1/users", {"username": "'; DROP TABLE users;--", "password": ADMIN_PASSWORD}),
    ],
)
def test_invalid_requests_are_redacted_and_do_not_mutate_state(env, path, payload):
    client, admin = env[3:]
    response = client.post(path, headers=admin, json=payload)
    assert response.status_code == 422
    assert response.json() == {"detail": "Invalid request"}
    assert client.get("/v1/users", headers=admin).json()[0]["username"] == "admin"


def test_secret_validation_never_echoes_payload(env, caplog):
    client, admin = env[3:]
    for payload in [
        {"value": "x" * 4097},
        {"value": "marker", "unexpected": "sensitive"},
        {"value": ""},
    ]:
        response = client.put("/v1/secrets/source", headers=admin, json=payload)
        assert response.status_code == 422
        assert response.json() == {"detail": "Invalid request"}
    assert "sensitive" not in caplog.text
    response = client.post(
        "/v1/sessions",
        content=b'{"password": "synthetic-marker",',
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 422
    assert "synthetic-marker" not in response.text


def test_bool_status_is_strict(env):
    client, admin = env[3:]
    user(client, admin)
    assert (
        client.patch("/v1/users/alice/status", headers=admin, json={"active": "false"}).status_code
        == 422
    )


def test_invalid_password_change_preserves_session_and_redacts(env):
    client, admin = env[3:]
    response = client.put(
        "/v1/me/password",
        headers=admin,
        json={"current_password": ADMIN_PASSWORD, "new_password": "short"},
    )
    assert response.status_code == 422
    assert ADMIN_PASSWORD not in response.text
    assert client.get("/v1/me", headers=admin).status_code == 200


def test_storage_failure_is_generic(env, monkeypatch):
    app, client, admin = env[2:]

    def broken():
        raise sqlite3.OperationalError("private-storage-details")

    monkeypatch.setattr(app.state.store, "connect", broken)
    response = client.get("/v1/me", headers=admin)
    assert response.status_code == 503
    assert response.json() == {"detail": "Storage unavailable"}


def test_configuration_and_environment(tmp_path, monkeypatch):
    for name, value in {
        "IAM_DATABASE": str(tmp_path / "custom.db"),
        "IAM_KEY_FILE": str(tmp_path / "custom.key"),
        "IAM_SESSION_SECONDS": "120",
        "IAM_IDLE_SECONDS": "30",
    }.items():
        monkeypatch.setenv(name, value)
    settings = Settings.from_env()
    assert settings.session_seconds == 120 and settings.idle_seconds == 30
    with pytest.raises(ValueError):
        replace(settings, idle_seconds=0)
    with pytest.raises(ValueError):
        replace(settings, key_file=settings.database)


def test_health_and_openapi_have_no_credentials(env):
    _, _, _, client, _ = env
    assert client.get("/health").json() == {"status": "ok", "component_id": "75"}
    assert "password_hash" not in client.get("/openapi.json").text
    assert client.get("/docs").status_code == 404


def test_cli_init_and_failure_do_not_print_passwords(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("IAM_DATABASE", str(tmp_path / "cli.db"))
    monkeypatch.setenv("IAM_KEY_FILE", str(tmp_path / "cli.key"))
    monkeypatch.setattr("sys.argv", ["platform-iam", "init"])
    monkeypatch.setattr("getpass.getpass", lambda prompt: ADMIN_PASSWORD)
    main()
    assert "Initialized" in capsys.readouterr().out
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2
    output = capsys.readouterr()
    assert ADMIN_PASSWORD not in output.err + output.out
    assert os.stat(tmp_path / "cli.key").st_mode & 0o777 == 0o600


def test_cli_mismatched_passwords(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["platform-iam", "init"])
    responses = iter([ADMIN_PASSWORD, "other"])
    monkeypatch.setattr("getpass.getpass", lambda prompt: next(responses))
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2
    assert ADMIN_PASSWORD not in capsys.readouterr().err


def test_oversized_and_chunked_requests_are_bounded(env):
    client, admin = env[3:]
    marker = b"synthetic-oversized-marker"
    for content in [marker * 1000, iter([marker * 400, marker * 400])]:
        response = client.put("/v1/secrets/source", headers=admin, content=content)
        assert response.status_code == 413
        assert response.json() == {"detail": "Request too large"}
        assert response.headers["cache-control"] == "no-store"
        assert marker.decode() not in response.text
