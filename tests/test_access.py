import json
from concurrent.futures import ThreadPoolExecutor

import pytest
from conftest import ADMIN_PASSWORD, USER_PASSWORD, login, role, user
from fastapi.testclient import TestClient

from platform_iam.api import create_app


@pytest.mark.parametrize(
    "method,path,body",
    [
        ("GET", "/v1/me", None),
        ("GET", "/v1/users", None),
        ("GET", "/v1/roles", None),
        ("GET", "/v1/actions", None),
        ("GET", "/v1/audit", None),
        ("PUT", "/v1/secrets/source", {"value": "sample"}),
        ("GET", "/v1/secrets/source", None),
        ("DELETE", "/v1/secrets/source", None),
        ("POST", "/v1/users", {"username": "bob", "password": USER_PASSWORD}),
        ("POST", "/v1/roles", {"name": "reader"}),
        ("PUT", "/v1/users/admin/roles", {"roles": []}),
        ("PUT", "/v1/roles/reader/grants", {"grants": []}),
        ("PATCH", "/v1/users/admin/status", {"active": False}),
        (
            "PUT",
            "/v1/me/password",
            {"current_password": ADMIN_PASSWORD, "new_password": USER_PASSWORD},
        ),
        ("DELETE", "/v1/sessions/current", None),
    ],
)
def test_all_routes_require_authentication(env, method, path, body):
    client = env[3]
    response = client.request(method, path, json=body)
    assert response.status_code == 401
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    "method,path,body",
    [
        ("GET", "/v1/users", None),
        ("GET", "/v1/roles", None),
        ("GET", "/v1/audit", None),
        ("PUT", "/v1/secrets/source", {"value": "sample"}),
        ("GET", "/v1/secrets/source", None),
        ("DELETE", "/v1/secrets/source", None),
        ("POST", "/v1/users", {"username": "bob", "password": USER_PASSWORD}),
        ("POST", "/v1/roles", {"name": "reader"}),
        ("PUT", "/v1/users/alice/roles", {"roles": ["administrator"]}),
        ("PUT", "/v1/roles/administrator/grants", {"grants": []}),
        ("PATCH", "/v1/users/admin/status", {"active": False}),
    ],
)
def test_default_deny_and_no_self_escalation(env, method, path, body):
    _, _, _, client, admin = env
    alice = user(client, admin)
    assert client.request(method, path, headers=alice, json=body).status_code == 403
    assert client.get("/v1/me", headers=alice).json()["roles"] == []


def test_exact_resource_grant_and_cross_user_isolation(env):
    _, _, _, client, admin = env
    role(client, admin, grants=[{"action": "secrets:read", "resource": "alice-source"}])
    alice = user(client, admin, roles=["reader"])
    bob = user(client, admin, "bob")
    for name in ["alice-source", "bob-source"]:
        assert (
            client.put(f"/v1/secrets/{name}", headers=admin, json={"value": name}).status_code
            == 204
        )
    assert client.get("/v1/secrets/alice-source", headers=alice).json()["value"] == "alice-source"
    for name in ["bob-source", "alice-source-extra", "missing"]:
        assert client.get(f"/v1/secrets/{name}", headers=alice).status_code == 403
    assert (
        client.put(
            "/v1/secrets/alice-source", headers=alice, json={"value": "overwrite"}
        ).status_code
        == 403
    )
    assert client.delete("/v1/secrets/alice-source", headers=alice).status_code == 403
    assert client.get("/v1/secrets/alice-source", headers=bob).status_code == 403


def test_wildcard_grants_and_secret_lifecycle(env):
    _, _, _, client, admin = env
    role(
        client,
        admin,
        "operator",
        grants=[{"action": f"secrets:{action}"} for action in ["read", "write", "delete"]],
    )
    alice = user(client, admin, roles=["operator"])
    for value in ["first", "second"]:
        assert (
            client.put("/v1/secrets/source", headers=alice, json={"value": value}).status_code
            == 204
        )
        assert client.get("/v1/secrets/source", headers=alice).json() == {
            "name": "source",
            "value": value,
        }
    assert client.delete("/v1/secrets/source", headers=alice).status_code == 204
    assert client.get("/v1/secrets/source", headers=alice).status_code == 404
    assert client.delete("/v1/secrets/source", headers=alice).status_code == 404


def test_role_change_revokes_all_sessions(env):
    _, _, _, client, admin = env
    alice = user(client, admin)
    second = login(client)
    role(client, admin)
    assert (
        client.put("/v1/users/alice/roles", headers=admin, json={"roles": ["reader"]}).status_code
        == 204
    )
    for headers in [alice, second]:
        assert client.get("/v1/me", headers=headers).status_code == 401
    assert client.get("/v1/me", headers=login(client)).json()["roles"] == ["reader"]


def test_grant_change_revokes_affected_sessions(env):
    _, _, _, client, admin = env
    role(client, admin, grants=[{"action": "secrets:read"}])
    alice = user(client, admin, roles=["reader"])
    assert (
        client.put("/v1/roles/reader/grants", headers=admin, json={"grants": []}).status_code == 204
    )
    assert client.get("/v1/me", headers=alice).status_code == 401
    assert client.get("/v1/secrets/source", headers=login(client)).status_code == 403


def test_deactivate_reactivate_does_not_resurrect_sessions(env):
    _, _, _, client, admin = env
    alice = user(client, admin)
    assert (
        client.patch("/v1/users/alice/status", headers=admin, json={"active": False}).status_code
        == 204
    )
    assert client.get("/v1/me", headers=alice).status_code == 401
    assert (
        client.post(
            "/v1/sessions", json={"username": "alice", "password": USER_PASSWORD}
        ).status_code
        == 401
    )
    assert (
        client.patch("/v1/users/alice/status", headers=admin, json={"active": True}).status_code
        == 204
    )
    assert client.get("/v1/me", headers=alice).status_code == 401
    assert client.get("/v1/me", headers=login(client)).status_code == 200


@pytest.mark.parametrize(
    "path,body",
    [
        ("/v1/users/admin/roles", {"roles": []}),
        ("/v1/roles/administrator/grants", {"grants": []}),
    ],
)
def test_admin_lockout_protection(env, path, body):
    client, admin = env[3:]
    assert client.put(path, headers=admin, json=body).status_code == 409
    assert (
        client.patch("/v1/users/admin/status", headers=admin, json={"active": False}).status_code
        == 409
    )
    assert client.get("/v1/me", headers=admin).status_code == 200


def test_admin_can_delegate_and_disable_old_admin(env):
    client, admin = env[3:]
    alice = user(client, admin, roles=["administrator"])
    assert (
        client.patch("/v1/users/admin/status", headers=alice, json={"active": False}).status_code
        == 204
    )
    assert client.get("/v1/me", headers=admin).status_code == 401
    assert client.get("/v1/users", headers=alice).status_code == 200


def test_user_manager_cannot_delegate_roles_without_role_management(env):
    client, admin = env[3:]
    role(client, admin, "user-manager", grants=[{"action": "users:manage"}])
    manager = user(client, admin, roles=["user-manager"])
    result = client.post(
        "/v1/users",
        headers=manager,
        json={"username": "bob", "password": USER_PASSWORD, "roles": ["administrator"]},
    )
    assert result.status_code == 403
    assert "bob" not in [u["username"] for u in client.get("/v1/users", headers=admin).json()]


def test_duplicate_and_unknown_inputs_leave_state_unchanged(env):
    client, admin = env[3:]
    role(client, admin)
    assert client.post("/v1/roles", headers=admin, json={"name": "reader"}).status_code == 409
    assert (
        client.post(
            "/v1/users",
            headers=admin,
            json={"username": "alice", "password": USER_PASSWORD, "roles": ["missing"]},
        ).status_code
        == 422
    )
    assert (
        client.put("/v1/users/missing/roles", headers=admin, json={"roles": []}).status_code == 404
    )
    assert (
        client.put("/v1/roles/missing/grants", headers=admin, json={"grants": []}).status_code
        == 422
    )
    user(client, admin)
    assert (
        client.post(
            "/v1/users", headers=admin, json={"username": "alice", "password": USER_PASSWORD}
        ).status_code
        == 409
    )
    assert (
        client.put("/v1/users/alice/roles", headers=admin, json={"roles": ["missing"]}).status_code
        == 422
    )
    assert client.get("/v1/me", headers=login(client)).json()["roles"] == []


def test_persistence_and_restart(env):
    settings, clock, _, client, admin = env
    alice = user(client, admin)
    client.put("/v1/secrets/source", headers=admin, json={"value": "persistent"})
    with TestClient(create_app(settings, clock=clock)) as restarted:
        assert restarted.get("/v1/me", headers=alice).status_code == 200
        assert restarted.get("/v1/secrets/source", headers=admin).json()["value"] == "persistent"
        assert restarted.get("/v1/secrets/source", headers=alice).status_code == 403


def test_concurrent_writes_preserve_complete_records_and_audit(env):
    _, _, _, client, admin = env

    def put(i):
        return client.put(
            "/v1/secrets/source", headers=admin, json={"value": f"value-{i}"}
        ).status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert list(pool.map(put, range(12))) == [204] * 12
    assert client.get("/v1/secrets/source", headers=admin).json()["value"] in {
        f"value-{i}" for i in range(12)
    }
    events = client.get("/v1/audit", headers=admin).json()
    assert len([e for e in events if e["action"] == "secret_write"]) == 12


def test_audit_pagination_and_sensitive_data_redaction(env, caplog):
    _, _, _, client, admin = env
    alice = user(client, admin)
    sensitive = "synthetic-secret-marker-only"
    client.put("/v1/secrets/source", headers=admin, json={"value": sensitive})
    client.get("/v1/secrets/source", headers=alice)
    events = client.get("/v1/audit", headers=admin, params={"limit": 2}).json()
    more = client.get("/v1/audit", headers=admin, params={"after": events[-1]["id"]}).json()
    assert all(e["id"] > events[-1]["id"] for e in more)
    assert any(e["outcome"] == "denied" for e in more)
    text = json.dumps(events + more) + caplog.text + client.get("/v1/users", headers=admin).text
    for marker in [sensitive, ADMIN_PASSWORD, USER_PASSWORD, admin["Authorization"].split()[1]]:
        assert marker not in text
    assert client.get("/v1/audit", headers=admin, params={"limit": 1001}).status_code == 422
