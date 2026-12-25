"""Fails if the monitor port listens anywhere other than loopback or Tailscale."""

import subprocess
import sys

from core.health import FAIL, report
from core.kill_switch import KillSwitch
from core.ledger import Database
from core.paths import state_db
from ui.monitor_approvals.server import bind_config, is_private_bind


def listeners(ss_output: str, port: int) -> list[str]:
    found = []
    for line in ss_output.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        address, _, local_port = fields[3].rpartition(":")
        if local_port == str(port):
            found.append(address.strip("[]").split("%")[0])
    return found


def main() -> int:
    address, port = bind_config()
    try:
        output = subprocess.run(["ss", "-ltnH"], capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"FAIL cannot list listeners: {exc}")
        return 1
    found = listeners(output, port)
    public = [a for a in found if not is_private_bind(a)]
    ok = is_private_bind(address) and not public
    print(f"{'ok' if is_private_bind(address) else 'FAIL'} configured bind {address}:{port}")
    print(f"{'FAIL public listener ' + ', '.join(public) if public else 'ok no public listener'} on port {port}"
          f" ({'listening' if found else 'monitor not running'})")
    print(f"kill switch: {'HALTED' if KillSwitch().is_active() else 'running'}")
    db = Database(state_db()) if state_db().exists() else None
    for level, message in report(db):
        print(f"{level} {message}")
        ok = ok and level != FAIL
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
