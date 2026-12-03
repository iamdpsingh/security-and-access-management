"""Versioned JSON API. Every protected operation checks current database policy."""

import sqlite3
from contextlib import contextmanager
from typing import Annotated, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints, model_validator

from platform_iam.config import Settings
from platform_iam.middleware import BodyLimit
from platform_iam.store import ACTIONS, ADMIN, PASSWORDS, Store, digest

Name = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{2,63}$")]
Resource = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")]
Password = Annotated[SecretStr, Field(min_length=15, max_length=128)]
Action = Literal[
    "users:manage", "roles:manage", "secrets:read", "secrets:write", "secrets:delete", "audit:read"
]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(Input):
    username: Name
    password: Annotated[SecretStr, Field(min_length=1, max_length=128)]


class UserCreate(Input):
    username: Name
    password: Password
    roles: list[Name] = Field(default_factory=list, max_length=100)


class Roles(Input):
    roles: list[Name] = Field(max_length=100)


class Status(Input):
    active: bool = Field(strict=True)


class Grant(Input):
    action: Action
    resource: Annotated[
        str, StringConstraints(pattern=r"^(\*|[A-Za-z0-9][A-Za-z0-9_.:-]{0,127})$")
    ] = "*"

    @model_validator(mode="after")
    def global_scope(self):
        if not self.action.startswith("secrets:") and self.resource != "*":
            raise ValueError("Management permissions must use global scope")
        return self


class RoleCreate(Input):
    name: Name
    grants: list[Grant] = Field(default_factory=list, max_length=100)


class Grants(Input):
    grants: list[Grant] = Field(max_length=100)


class PasswordChange(Input):
    current_password: Annotated[SecretStr, Field(min_length=1, max_length=128)]
    new_password: Password


class SecretValue(Input):
    value: Annotated[SecretStr, Field(min_length=1, max_length=4096)]


def create_app(settings: Settings | None = None, *, clock=None) -> FastAPI:
    store = Store(settings or Settings.from_env(), **({"clock": clock} if clock else {}))
    app = FastAPI(title="Financial Platform IAM", version="0.1.0", docs_url=None, redoc_url=None)
    app.state.store = store
    app.add_middleware(BodyLimit)

    @app.middleware("http")
    async def response_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        # Default validation details can echo passwords or submitted secret values.
        return JSONResponse(status_code=422, content={"detail": "Invalid request"})

    @app.exception_handler(sqlite3.OperationalError)
    async def storage_error(request, exc):
        return JSONResponse(status_code=503, content={"detail": "Storage unavailable"})

    @contextmanager
    def authorized(request, action=None, resource="*"):
        header = request.headers.get("authorization", "")
        kind, _, token = header.partition(" ")
        if kind.lower() != "bearer" or len(token) != 43:
            raise HTTPException(
                401, "Bearer session required", headers={"WWW-Authenticate": "Bearer"}
            )
        with store.transaction() as db:
            actor = store.authenticate(db, token)
            if action:
                store.authorize(db, actor, action, resource)
            yield db, actor, token

    def user_view(db, username):
        row = db.execute(
            "SELECT username,active FROM users WHERE username=?", (username,)
        ).fetchone()
        roles = [
            r[0]
            for r in db.execute(
                "SELECT role FROM user_roles WHERE username=? ORDER BY role", (username,)
            )
        ]
        return {"username": row["username"], "active": bool(row["active"]), "roles": roles}

    def write_grants(db, role, grants):
        db.execute("DELETE FROM grants WHERE role=?", (role,))
        db.executemany(
            "INSERT OR IGNORE INTO grants VALUES (?,?,?)",
            [(role, g.action, g.resource) for g in grants],
        )

    @app.get("/health")
    def health():
        with store.transaction() as db:
            db.execute("SELECT 1")
        return {"status": "ok", "component_id": "75"}

    @app.post("/v1/sessions", status_code=201)
    def login(body: Login):
        with store.transaction() as db:
            return store.login(db, body.username, body.password.get_secret_value())

    @app.delete("/v1/sessions/current", status_code=204)
    def logout(request: Request):
        with authorized(request) as (db, actor, token):
            db.execute("DELETE FROM sessions WHERE token_hash=?", (digest(token),))
            store.event(db, actor, "logout")

    @app.get("/v1/me")
    def me(request: Request):
        with authorized(request) as (db, actor, _):
            return user_view(db, actor)

    @app.put("/v1/me/password", status_code=204)
    def password_change(request: Request, body: PasswordChange):
        with authorized(request) as (db, actor, _):
            user = db.execute(
                "SELECT password_hash FROM users WHERE username=?", (actor,)
            ).fetchone()
            if not store.verify_password(user[0], body.current_password.get_secret_value()):
                store.event(db, actor, "password_change", outcome="denied")
                raise HTTPException(401, "Invalid credentials")
            db.execute(
                "UPDATE users SET password_hash=? WHERE username=?",
                (PASSWORDS.hash(body.new_password.get_secret_value()), actor),
            )
            db.execute("DELETE FROM sessions WHERE username=?", (actor,))
            store.event(db, actor, "password_change")

    @app.get("/v1/users")
    def users(request: Request):
        with authorized(request, "users:manage") as (db, _, _):
            return [
                user_view(db, row[0])
                for row in db.execute("SELECT username FROM users ORDER BY username")
            ]

    @app.post("/v1/users", status_code=201)
    def create_user(request: Request, body: UserCreate):
        with authorized(request, "users:manage") as (db, actor, _):
            store.require_roles(db, body.roles)
            if db.execute("SELECT 1 FROM users WHERE username=?", (body.username,)).fetchone():
                raise HTTPException(409, "User already exists")
            # Role delegation requires role-management permission in addition to user creation.
            if body.roles:
                store.authorize(db, actor, "roles:manage")
            db.execute(
                "INSERT INTO users(username,password_hash) VALUES (?,?)",
                (body.username, PASSWORDS.hash(body.password.get_secret_value())),
            )
            db.executemany(
                "INSERT INTO user_roles VALUES (?,?)",
                [(body.username, role) for role in sorted(set(body.roles))],
            )
            store.event(db, actor, "user_create", body.username)
            return user_view(db, body.username)

    @app.put("/v1/users/{username}/roles", status_code=204)
    def set_roles(request: Request, username: Name, body: Roles):
        with authorized(request, "roles:manage") as (db, actor, _):
            store.require_user(db, username)
            store.require_roles(db, body.roles)
            store.protect_last_admin(db, username, roles=body.roles)
            db.execute("DELETE FROM user_roles WHERE username=?", (username,))
            db.executemany(
                "INSERT INTO user_roles VALUES (?,?)",
                [(username, role) for role in sorted(set(body.roles))],
            )
            db.execute("DELETE FROM sessions WHERE username=?", (username,))
            store.event(db, actor, "user_roles", username)

    @app.patch("/v1/users/{username}/status", status_code=204)
    def set_status(request: Request, username: Name, body: Status):
        with authorized(request, "users:manage") as (db, actor, _):
            store.require_user(db, username)
            store.protect_last_admin(db, username, active=body.active)
            db.execute("UPDATE users SET active=? WHERE username=?", (body.active, username))
            db.execute("DELETE FROM sessions WHERE username=?", (username,))
            store.event(db, actor, "user_status", username)

    @app.get("/v1/roles")
    def roles(request: Request):
        with authorized(request, "roles:manage") as (db, _, _):
            return [
                {
                    "name": role[0],
                    "grants": [
                        dict(g)
                        for g in db.execute(
                            "SELECT action,resource FROM grants WHERE role=? ORDER BY action,resource",
                            (role[0],),
                        )
                    ],
                }
                for role in db.execute("SELECT name FROM roles ORDER BY name")
            ]

    @app.post("/v1/roles", status_code=201)
    def create_role(request: Request, body: RoleCreate):
        with authorized(request, "roles:manage") as (db, actor, _):
            if db.execute("SELECT 1 FROM roles WHERE name=?", (body.name,)).fetchone():
                raise HTTPException(409, "Role already exists")
            db.execute("INSERT INTO roles VALUES (?)", (body.name,))
            write_grants(db, body.name, body.grants)
            store.event(db, actor, "role_create", body.name)
            return {"name": body.name}

    @app.put("/v1/roles/{role}/grants", status_code=204)
    def set_grants(request: Request, role: Name, body: Grants):
        with authorized(request, "roles:manage") as (db, actor, _):
            store.require_roles(db, [role])
            if role == ADMIN:
                raise HTTPException(409, "Administrator grants are immutable")
            write_grants(db, role, body.grants)
            db.execute(
                "DELETE FROM sessions WHERE username IN (SELECT username FROM user_roles WHERE role=?)",
                (role,),
            )
            store.event(db, actor, "role_grants", role)

    @app.put("/v1/secrets/{name}", status_code=204)
    def put_secret(request: Request, name: Resource, body: SecretValue):
        with authorized(request, "secrets:write", name) as (db, actor, _):
            db.execute(
                "INSERT INTO secrets VALUES (?,?) ON CONFLICT(name) DO UPDATE SET ciphertext=excluded.ciphertext",
                (name, store.encrypt(name, body.value.get_secret_value())),
            )
            store.event(db, actor, "secret_write", name)

    @app.get("/v1/secrets/{name}")
    def get_secret(request: Request, name: Resource):
        with authorized(request, "secrets:read", name) as (db, actor, _):
            row = db.execute("SELECT ciphertext FROM secrets WHERE name=?", (name,)).fetchone()
            if not row:
                raise HTTPException(404, "Secret not found")
            value = store.decrypt(name, row[0])
            store.event(db, actor, "secret_read", name)
            return {"name": name, "value": value}

    @app.delete("/v1/secrets/{name}", status_code=204)
    def delete_secret(request: Request, name: Resource):
        with authorized(request, "secrets:delete", name) as (db, actor, _):
            if not db.execute("DELETE FROM secrets WHERE name=?", (name,)).rowcount:
                raise HTTPException(404, "Secret not found")
            store.event(db, actor, "secret_delete", name)

    @app.get("/v1/audit")
    def audit(
        request: Request,
        after: Annotated[int, Query(ge=0)] = 0,
        limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    ):
        with authorized(request, "audit:read") as (db, _, _):
            return [
                dict(row)
                for row in db.execute(
                    "SELECT * FROM audit WHERE id>? ORDER BY id LIMIT ?", (after, limit)
                )
            ]

    @app.get("/v1/actions")
    def actions(request: Request):
        with authorized(request):
            return {"actions": sorted(ACTIONS)}

    return app
