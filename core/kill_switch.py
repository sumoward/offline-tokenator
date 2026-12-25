"""File-flag kill switch. Usage: python -m core.kill_switch halt|resume|status"""

import sys
from pathlib import Path

from core.paths import state_db, state_dir


class KillSwitch:
    def __init__(self, flag_path=None):
        self.flag_path = Path(flag_path) if flag_path else state_dir() / "KILL"

    def is_active(self) -> bool:
        try:
            self.flag_path.stat()
        except FileNotFoundError:
            return False
        except OSError:
            pass
        return True

    def halt(self) -> None:
        self.flag_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.flag_path.touch()

    def resume(self) -> None:
        self.flag_path.unlink(missing_ok=True)


def main(argv=None) -> int:
    from core.approvals import ApprovalStore
    from core.ledger import Database, Ledger

    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1 or argv[0] not in ("halt", "resume", "status"):
        print(__doc__, file=sys.stderr)
        return 2
    switch = KillSwitch()
    if argv[0] == "halt":
        switch.halt()
        db = Database(state_db())
        halted = ApprovalStore(db).halt_pending(Ledger(db))
        print(f"halted; {halted} pending action(s) cancelled")
    elif argv[0] == "resume":
        switch.resume()
        print("resumed")
    else:
        print("halted" if switch.is_active() else "running")
    return 0


if __name__ == "__main__":
    sys.exit(main())
