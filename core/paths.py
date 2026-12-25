import os
from pathlib import Path


def state_dir() -> Path:
    return Path(os.environ.get("OFFLINE_TOKENATOR_STATE") or Path.home() / ".local/share/offline-tokenator")


def state_db() -> Path:
    return state_dir() / "state.db"
