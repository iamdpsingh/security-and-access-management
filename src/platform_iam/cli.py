"""Local initialization and loopback server; no bootstrap credential CLI argument."""

import argparse
import getpass
import os

import uvicorn
from cryptography.fernet import Fernet
from pydantic import ValidationError

from platform_iam.api import UserCreate, create_app
from platform_iam.config import Settings
from platform_iam.store import Store


def initialize(settings: Settings, username: str, password: str):
    user = UserCreate(username=username, password=password)
    settings.key_file.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if settings.key_file.parent.stat().st_mode & 0o077:
        raise ValueError("Key directory must have mode 0700")
    if not settings.key_file.exists():
        # Never silently create a replacement key for an existing database.
        if settings.database.exists():
            raise ValueError("Existing database has no key; restore its original key")
        fd = os.open(settings.key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(Fernet.generate_key())
    store = Store(settings)
    store.bootstrap(user.username, user.password.get_secret_value())


def main():
    parser = argparse.ArgumentParser(description="Component 75 — local IAM")
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="Initialize once using an interactive password prompt")
    init.add_argument("--username", default="admin")
    serve = sub.add_parser("serve", help="Serve the API on loopback only")
    serve.add_argument("--port", type=int, default=8075)
    args = parser.parse_args()
    try:
        settings = Settings.from_env()
        if args.command == "init":
            first = getpass.getpass("Administrator password (15–128 characters): ")
            if first != getpass.getpass("Confirm password: "):
                raise ValueError("Passwords do not match")
            initialize(settings, args.username, first)
            print("Initialized. Start with: platform-iam serve")
        else:
            uvicorn.run(create_app(settings), host="127.0.0.1", port=args.port, access_log=False)
    except (ValueError, ValidationError):
        # ValidationError can include sensitive input; do not print it.
        parser.exit(
            2,
            "Initialization/configuration failed. Check private paths, key, username, and password requirements.\n",
        )
