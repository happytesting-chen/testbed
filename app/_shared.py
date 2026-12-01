"""Shared initialization for public_app and evidence_api.

Both apps share one Settings instance and one Database connection.
"""
from .config import Settings, load_settings
from .db import Database

_settings: Settings | None = None
_db: Database | None = None


def shared() -> tuple[Settings, Database]:
    global _settings, _db
    if _settings is None:
        _settings = load_settings()
        _db = Database(_settings.data_dir)
    return _settings, _db
