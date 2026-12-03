"""Transactional SQLite storage and reviewed cryptographic library primitives."""

import hashlib
import json
import os
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException

from platform_iam.config import Settings

ACTIONS = frozenset(
    {
        "users:manage",
        "roles:manage",
        "secrets:read",
        "secrets:write",
        "secrets:delete",
        "audit:read",
    }
)
ADMIN = "administrator"
PASSWORDS = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1, type=Type.ID)
SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata (name TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS roles (name TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS user_roles (
    username TEXT NOT NULL REFERENCES users(username), role TEXT NOT NULL REFERENCES roles(name),
    PRIMARY KEY(username, role)
);
CREATE TABLE IF NOT EXISTS grants (
    role TEXT NOT NULL REFERENCES roles(name), action TEXT NOT NULL, resource TEXT NOT NULL,
    PRIMARY KEY(role, action, resource)
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY, username TEXT NOT NULL REFERENCES users(username),
    created REAL NOT NULL, last_seen REAL NOT NULL, expires REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS login_failures (username TEXT PRIMARY KEY, failures INTEGER NOT NULL, until REAL NOT NULL);
CREATE TABLE IF NOT EXISTS secrets (name TEXT PRIMARY KEY, ciphertext BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY, occurred REAL NOT NULL, actor TEXT, action TEXT NOT NULL,
    resource TEXT NOT NULL, outcome TEXT NOT NULL
);
"""


def private_file(path: Path):
    """Fail closed on symlinks, broad file access, or shared data directories."""
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if path.parent.stat().st_mode & 0o077:
        raise ValueError("Data directory must have mode 0700")
    if path.is_symlink():
        raise ValueError("Data files must not be symlinks")
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    if path.stat().st_mode & 0o077:
        raise ValueError("Data files must have mode 0600")


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Store:
    def __init__(self, settings: Settings, clock=time.time):
        self.settings = settings
        self.clock = clock
        if not settings.key_file.is_file() or settings.key_file.is_symlink():
            raise ValueError("Initialize a private encryption key before starting")
        if settings.key_file.stat().st_mode & 0o077:
            raise ValueError("Key file must have mode 0600")
        self.cipher = Fernet(settings.key_file.read_bytes().strip())
        private_file(settings.database)
        with closing(self.connect()) as db, db:
            db.executescript(SCHEMA)
            row = db.execute("SELECT value FROM metadata WHERE name='key_check'").fetchone()
            if row:
                try:
                    if self.cipher.decrypt(row[0]) != b"platform-iam-key-v1":
                        raise ValueError("Key check failed")
                except InvalidToken as exc:
                    raise ValueError("Encryption key does not match this database") from exc
            else:
                db.execute(
                    "INSERT INTO metadata VALUES ('key_check', ?)",
                    (self.cipher.encrypt(b"platform-iam-key-v1"),),
                )
        # An unknown username still receives a real Argon2 verification.
        self.dummy_hash = PASSWORDS.hash(secrets.token_urlsafe(32))

    def connect(self):
        db = sqlite3.connect(self.settings.database, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    @contextmanager
    def transaction(self):
        db = self.connect()
        try:
            # Authorization and mutation share a serializable write transaction.
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except HTTPException as exc:
            if exc.status_code in {401, 403, 429}:
                # Rejections occur before business writes; retain security events/throttle state.
                db.commit()
            else:
                db.rollback()
            raise
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def event(self, db, actor, action, resource="*", outcome="allowed"):
        db.execute(
            "INSERT INTO audit(occurred,actor,action,resource,outcome) VALUES (?,?,?,?,?)",
            (self.clock(), actor, action, resource, outcome),
        )

    def bootstrap(self, username, password):
        with self.transaction() as db:
            if db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
                raise ValueError("Bootstrap is allowed only for an empty user database")
            db.execute(
                "INSERT INTO users(username,password_hash) VALUES (?,?)",
                (username, PASSWORDS.hash(password)),
            )
            db.execute("INSERT INTO roles VALUES (?)", (ADMIN,))
            db.execute("INSERT INTO user_roles VALUES (?,?)", (username, ADMIN))
            db.executemany(
                "INSERT INTO grants VALUES (?,?,?)",
                [(ADMIN, action, "*") for action in sorted(ACTIONS)],
            )
            self.event(db, username, "bootstrap")

    def verify_password(self, encoded, password):
        try:
            return PASSWORDS.verify(encoded, password)
        except (VerificationError, InvalidHashError):
            return False

    def login(self, db, username, password):
        now = self.clock()
        db.execute("DELETE FROM login_failures WHERE until <= ?", (now,))
        db.execute(
            "DELETE FROM sessions WHERE expires <= ? OR last_seen <= ?",
            (now, now - self.settings.idle_seconds),
        )
        failure = db.execute(
            "SELECT * FROM login_failures WHERE username=?", (username,)
        ).fetchone()
        if failure and failure["failures"] >= self.settings.login_attempts:
            self.event(db, username, "login", outcome="throttled")
            raise HTTPException(
                429,
                "Too many login attempts",
                headers={"Retry-After": str(max(1, int(failure["until"] - now)))},
            )
        user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        valid = self.verify_password(user["password_hash"] if user else self.dummy_hash, password)
        if not valid or not user or not user["active"]:
            db.execute(
                "INSERT INTO login_failures VALUES (?,1,?) ON CONFLICT(username) DO UPDATE SET failures=failures+1",
                (username, now + self.settings.login_window_seconds),
            )
            self.event(db, username, "login", outcome="denied")
            raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"})
        if PASSWORDS.check_needs_rehash(user["password_hash"]):
            db.execute(
                "UPDATE users SET password_hash=? WHERE username=?",
                (PASSWORDS.hash(password), username),
            )
        db.execute("DELETE FROM login_failures WHERE username=?", (username,))
        token = secrets.token_urlsafe(32)
        db.execute(
            "INSERT INTO sessions VALUES (?,?,?,?,?)",
            (digest(token), username, now, now, now + self.settings.session_seconds),
        )
        self.event(db, username, "login")
        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_in": self.settings.session_seconds,
        }

    def authenticate(self, db, token):
        now = self.clock()
        row = db.execute(
            "SELECT s.*,u.active FROM sessions s JOIN users u USING(username) WHERE token_hash=?",
            (digest(token),),
        ).fetchone()
        if (
            not row
            or not row["active"]
            or row["expires"] <= now
            or row["last_seen"] + self.settings.idle_seconds <= now
        ):
            if row:
                db.execute("DELETE FROM sessions WHERE token_hash=?", (digest(token),))
            raise HTTPException(
                401, "Invalid or expired session", headers={"WWW-Authenticate": "Bearer"}
            )
        db.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?", (now, digest(token)))
        return row["username"]

    def authorize(self, db, actor, action, resource="*"):
        allowed = db.execute(
            "SELECT 1 FROM grants g JOIN user_roles r ON g.role=r.role WHERE r.username=? AND g.action=? AND g.resource IN ('*',?)",
            (actor, action, resource),
        ).fetchone()
        if not allowed:
            self.event(db, actor, action, resource, "denied")
            raise HTTPException(403, "Permission denied")

    def require_user(self, db, username):
        if not db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            raise HTTPException(404, "User not found")

    def require_roles(self, db, roles):
        for role in roles:
            if not db.execute("SELECT 1 FROM roles WHERE name=?", (role,)).fetchone():
                raise HTTPException(422, "Unknown role")

    def protect_last_admin(self, db, username, *, active=True, roles=None):
        is_admin = db.execute(
            "SELECT 1 FROM user_roles WHERE username=? AND role=?", (username, ADMIN)
        ).fetchone()
        if is_admin and (not active or (roles is not None and ADMIN not in roles)):
            count = db.execute(
                "SELECT COUNT(*) FROM user_roles r JOIN users u USING(username) WHERE r.role=? AND u.active=1 AND u.username<>?",
                (ADMIN, username),
            ).fetchone()[0]
            if count == 0:
                raise HTTPException(409, "Cannot remove the last active administrator")

    def encrypt(self, name, value):
        return self.cipher.encrypt(json.dumps({"name": name, "value": value}).encode())

    def decrypt(self, name, ciphertext):
        try:
            payload = json.loads(self.cipher.decrypt(ciphertext))
            if payload["name"] != name:
                raise ValueError("Secret binding mismatch")
            return payload["value"]
        except (InvalidToken, ValueError, KeyError, TypeError) as exc:
            raise HTTPException(503, "Secret integrity check failed") from exc
