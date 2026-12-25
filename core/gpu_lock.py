"""Yield the GPU to interactive use. Unknown GPU state counts as busy."""

import fcntl
import subprocess
from contextlib import contextmanager
from pathlib import Path

from core.paths import state_dir


def free_vram_mib():
    try:
        out = subprocess.run(
            ["nvidia-smi", "--query-gpu=memory.free", "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=10, check=True,
        ).stdout
        return int(out.split()[0])
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        return None


class GpuLock:
    def __init__(self, min_free_mib=8000, directory=None, probe=free_vram_mib):
        directory = Path(directory) if directory else state_dir()
        self.lock_path = directory / "gpu.lock"
        self.interactive_flag = directory / "INTERACTIVE"
        self.min_free_mib = min_free_mib
        self.probe = probe

    @contextmanager
    def background(self):
        """Yields True if a background job may use the GPU now, else False."""
        self.lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with open(self.lock_path, "w") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                yield False
                return
            free = self.probe()
            yield not self.interactive_flag.exists() and free is not None and free >= self.min_free_mib
