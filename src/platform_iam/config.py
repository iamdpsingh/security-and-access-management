"""Explicit configuration; no generated production defaults for key material."""

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    database: Path
    key_file: Path
    session_seconds: int = 3600
    idle_seconds: int = 900
    login_attempts: int = 5
    login_window_seconds: int = 300

    def __post_init__(self):
        if (
            min(
                self.session_seconds,
                self.idle_seconds,
                self.login_attempts,
                self.login_window_seconds,
            )
            < 1
        ):
            raise ValueError("Time limits and attempt limits must be positive")
        if self.database.resolve() == self.key_file.resolve():
            raise ValueError("Database and encryption key must be separate files")

    @classmethod
    def from_env(cls):
        return cls(
            database=Path(os.environ.get("IAM_DATABASE", ".local/iam.db")),
            key_file=Path(os.environ.get("IAM_KEY_FILE", ".local/iam.key")),
            session_seconds=int(os.environ.get("IAM_SESSION_SECONDS", "3600")),
            idle_seconds=int(os.environ.get("IAM_IDLE_SECONDS", "900")),
            login_attempts=int(os.environ.get("IAM_LOGIN_ATTEMPTS", "5")),
            login_window_seconds=int(os.environ.get("IAM_LOGIN_WINDOW_SECONDS", "300")),
        )
