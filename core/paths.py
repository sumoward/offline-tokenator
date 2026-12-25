import os
from pathlib import Path


def state_dir() -> Path:
    path = Path(os.environ.get("OFFLINE_TOKENATOR_STATE") or Path.home() / ".local/share/offline-tokenator")
    # A relative path would give processes started elsewhere a different kill switch.
    if not path.is_absolute():
        raise ValueError(f"OFFLINE_TOKENATOR_STATE must be an absolute path, got: {path}")
    return path


def state_db() -> Path:
    return state_dir() / "state.db"
