"""M1 pre-connector acceptance checks for Offline Tokenator.

python -m core.acceptance                 run local code/runtime gates (marks host-only checks UNVERIFIED)
python -m core.acceptance --host-checks   also require target-host OS keyring and restic availability
"""

import argparse
import json
import os
import shutil
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from core.actions import ActionRequest
from core.approvals import ApprovalStore
from core.config import ROOT, load_yaml
from core.gpu_lock import GpuLock
from core.health import watch_status
from core.kill_switch import KillSwitch
from core.ledger import Database, Ledger
from core.policy_gate import Gate, Policy
from core.scheduler import load_watches, run_once
from core.vault import VaultError, os_keyring
from evals.runner import _regression_paths, run_regression
from ui.monitor_approvals.server import bind_config, is_private_bind, make_server

PASS, WARN, FAIL, UNVERIFIED = "PASS", "WARN", "FAIL", "UNVERIFIED"

SMOKE_WATCHES = """\
timezone: UTC
watches:
  acceptance_recap:
    at_local: "09:00"
    policy: run_once_if_within_window
    window_end_local: "10:00"
    needs_gpu: true
    critical: true
  acceptance_sync:
    at_local: "09:00"
    policy: always_catch_up
"""


def run_acceptance(*, host_checks: bool = False) -> list[tuple[str, str, str]]:
    """Run all M1 pre-connector acceptance checks and return (status, name, detail)."""
    results: list[tuple[str, str, str]] = []

    # 1. Private binding enforcement
    bind_addr, bind_port = bind_config()
    if not is_private_bind(bind_addr):
        results.append((FAIL, "private_binding", f"configured bind {bind_addr!r} is not loopback or Tailscale"))
    else:
        try:
            with tempfile.TemporaryDirectory() as tmp:
                db = Database(Path(tmp) / "bind.db")
                make_server("0.0.0.0", 0, ApprovalStore(db), Ledger(db), KillSwitch(Path(tmp) / "KILL"), "tok")
            results.append((FAIL, "private_binding", "make_server accepted 0.0.0.0"))
        except ValueError:
            results.append((PASS, "private_binding", f"bind={bind_addr}:{bind_port}; public 0.0.0.0 refused"))

    # 2. Port collision warning (GPU Whisper on Legion defaults to 8765)
    if bind_port == 8765:
        results.append(
            (WARN, "port_collision", "monitor.port is 8765 (collides with Pi Swarm GPU Whisper if co-located)")
        )
    else:
        results.append((PASS, "port_collision", f"monitor.port={bind_port} avoids Whisper :8765"))

    # 3. Payment execution hard-denied
    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "pay.db")
        policy = Policy.load(ROOT / "config/policy.yaml")
        gate = Gate(policy, Ledger(db), ApprovalStore(db), KillSwitch(Path(tmp) / "K"))
        req = ActionRequest.new(
            "m1_pay_check", "payment", "execute_payment", {"payee": "Synthetic", "amount_eur": 10.0},
            tainted_by_untrusted_input=False,
        )
        decision = gate.evaluate(req)
        if decision.verdict == "deny" and decision.reason == "tier3_hard_ceiling":
            results.append((PASS, "payment_hard_deny", f"payment.execute_payment denied ({decision.reason})"))
        else:
            results.append((
                FAIL, "payment_hard_deny", f"expected tier3_hard_ceiling, got {decision.verdict} ({decision.reason})",
            ))

    # 4. OS keyring probe (host-dependent)
    try:
        backend = os_keyring()
        results.append((PASS, "os_keyring", f"secure backend available: {type(backend).__name__}"))
    except VaultError as exc:
        level = FAIL if host_checks else UNVERIFIED
        results.append((level, "os_keyring", f"{exc} (target Legion host check required)"))

    # 5. GPU lock contention + interactive fail-closed
    with tempfile.TemporaryDirectory() as tmp:
        lock_dir = Path(tmp)
        lock = GpuLock(min_free_mib=8000, directory=lock_dir, probe=lambda: 10000)
        with lock.background() as first:
            with lock.background() as second:
                contended_ok = first and not second
        lock.interactive_flag.write_text("1", encoding="utf-8")
        with lock.background() as interactive_ok:
            flag_blocked = not interactive_ok
        lock.interactive_flag.unlink()
        unknown_lock = GpuLock(min_free_mib=8000, directory=lock_dir, probe=lambda: None)
        with unknown_lock.background() as unknown_ok:
            unknown_blocked = not unknown_ok
        if contended_ok and flag_blocked and unknown_blocked:
            results.append((PASS, "gpu_lock", "exclusive lock, INTERACTIVE flag, and unknown-VRAM fail-closed ok"))
        else:
            detail = f"contended={contended_ok} flag={flag_blocked} unknown={unknown_blocked}"
            results.append((FAIL, "gpu_lock", detail))

    # 6. Supervised scheduler + dead-man arming
    try:
        load_watches(load_yaml(ROOT / "config/watches.yaml"))
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        results.append((FAIL, "supervised_scheduler", f"invalid watch configuration: {exc}"))
    else:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "sched.db"
            fixture_path = Path(tmp) / "watches.yaml"
            fixture_path.write_text(SMOKE_WATCHES, encoding="utf-8")
            now = datetime(2026, 12, 27, 9, 30, tzinfo=ZoneInfo("UTC"))
            gpu = GpuLock(min_free_mib=8000, directory=Path(tmp), probe=lambda: 10000)
            run_results = run_once(
                db_path=db_path,
                watches_path=fixture_path,
                kill_switch_path=Path(tmp) / "KILL",
                gpu_lock=gpu,
                clock=lambda: now,
            )
            status_lines = watch_status(Database(db_path), now, watches_path=fixture_path)
            dead_man_ok = any(level == "ok" and "critical watches ran" in msg for level, msg in status_lines)
            if dead_man_ok and all(v in ("ok", "caught_up") for v in run_results.values()):
                detail = f"all watches ran and armed dead-man ({len(run_results)})"
                results.append((PASS, "supervised_scheduler", detail))
            else:
                results.append((FAIL, "supervised_scheduler", f"results={run_results} status={status_lines}"))

    # 7. Regression replay
    reg_paths = _regression_paths()
    reg_failures = []
    for path in reg_paths:
        reg_failures.extend(f"{path.name}: {f}" for f in run_regression(json.loads(path.read_text(encoding="utf-8"))))
    if reg_paths and not reg_failures:
        results.append((PASS, "regression_replay", f"{len(reg_paths)} regression fixture(s) passed"))
    else:
        results.append((FAIL, "regression_replay", "; ".join(reg_failures) or "no regression fixtures found"))

    # 8. Backup script readiness (restic roundtrip is host-dependent)
    backup_script = ROOT / "scripts/backup.sh"
    if not (backup_script.exists() and os.access(backup_script, os.X_OK)):
        results.append((FAIL, "backup_restore", "scripts/backup.sh missing or not executable"))
    elif shutil.which("restic"):
        results.append((PASS, "backup_restore", "scripts/backup.sh executable and restic found on PATH"))
    else:
        level = FAIL if host_checks else UNVERIFIED
        results.append(
            (level, "backup_restore", "scripts/backup.sh executable; restic backup/restore host check UNVERIFIED")
        )

    return results


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Run Offline Tokenator M1 pre-connector acceptance checks.")
    parser.add_argument(
        "--host-checks", action="store_true",
        help="Fail if target-host dependencies (OS keyring, restic) are unavailable.",
    )
    args = parser.parse_args(argv)
    results = run_acceptance(host_checks=args.host_checks)
    for status, name, detail in results:
        print(f"[{status}] {name}: {detail}")
    failed = any(status == FAIL for status, _, _ in results)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
