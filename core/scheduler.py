"""Missed-run catch-up, idempotent watch runs, fail-soft fan-out and a dead-man check."""

from dataclasses import dataclass
from datetime import datetime, time, timedelta
from zoneinfo import ZoneInfo

from core.config import ConfigError
from core.kill_switch import KillSwitch
from core.ledger import Ledger, utcnow

POLICIES = ("run_once_if_within_window", "always_catch_up")
DONE = ("ok", "caught_up", "missed_skipped")


@dataclass(frozen=True)
class Watch:
    name: str
    at_local: time
    policy: str
    window_end_local: time | None = None
    needs_gpu: bool = False
    critical: bool = False


def load_watches(data: dict) -> tuple:
    zone = ZoneInfo(data["timezone"])
    watches = []
    for name, spec in data["watches"].items():
        end = spec.get("window_end_local")
        watch = Watch(
            name, time.fromisoformat(spec["at_local"]), spec["policy"],
            time.fromisoformat(end) if end else None, spec.get("needs_gpu", False), spec.get("critical", False),
        )
        if watch.policy not in POLICIES:
            raise ConfigError(f"{name}: unknown policy {watch.policy!r}")
        windowed = watch.policy == "run_once_if_within_window"
        if windowed and (not watch.window_end_local or watch.window_end_local <= watch.at_local):
            raise ConfigError(f"{name}: window_end_local must be after at_local")
        watches.append(watch)
    return zone, watches


class Scheduler:
    def __init__(self, cache, ledger: Ledger, kill_switch: KillSwitch, gpu_lock, zone: ZoneInfo, clock=utcnow):
        self.db = cache.db
        self.ledger = ledger
        self.kill_switch = kill_switch
        self.gpu_lock = gpu_lock
        self.zone = zone
        self.clock = clock
        self._backoff = {}
        self._halt_logged = set()

    def due_at(self, watch: Watch) -> datetime:
        now = self.clock().astimezone(self.zone)
        due = datetime.combine(now.date(), watch.at_local, self.zone)
        return due if due <= now else datetime.combine(now.date() - timedelta(days=1), watch.at_local, self.zone)

    def run_due(self, watches, jobs: dict) -> dict:
        """Run each due watch once; one failing watch never stops the others."""
        results = {}
        for watch in watches:
            try:
                results[watch.name] = self._run(watch, jobs.get(watch.name))
            except Exception as exc:
                results[watch.name] = "failed"
                self._log(watch, "failed", "failed", type(exc).__name__)
        return results

    def _run(self, watch, job):
        if self.kill_switch.is_active():
            # Once per halt, so a long halt does not fill the ledger.
            if watch.name not in self._halt_logged:
                self._log(watch, "halted", "halted", "halted_by_kill_switch")
                self._halt_logged.add(watch.name)
            return "halted"
        self._halt_logged.discard(watch.name)
        now = self.clock()
        due = self.due_at(watch)
        key = due.astimezone(ZoneInfo("UTC")).isoformat()
        previous = self._status(watch.name, key)
        if previous in DONE:
            return "already_run"
        if watch.policy == "run_once_if_within_window":
            end = datetime.combine(due.date(), watch.window_end_local, self.zone)
            if now > end:
                self._save(watch.name, key, None, "missed_skipped")
                self._log(watch, "missed_skipped", "blocked", "missed_window")
                return "missed_skipped"
        slot, _, retry_at = self._backoff.get(watch.name, (key, 0, now))
        if slot == key and now < retry_at:
            return "deferred"
        if watch.needs_gpu:
            with self.gpu_lock.background() as free:
                if not free:
                    self._back_off(watch, key)
                    self._save(watch.name, key, None, "yielded_gpu")
                    self._log(watch, "yielded_gpu", "blocked", "yielded_gpu")
                    return "yielded_gpu"
                return self._invoke(watch, job, due, key, previous)
        return self._invoke(watch, job, due, key, previous)

    def _invoke(self, watch, job, due, key, previous):
        started = self.clock()
        try:
            if job is None:
                raise LookupError("no job registered")
            job()
        except Exception as exc:
            self._back_off(watch, key)
            self._save(watch.name, key, started, "failed")
            self._log(watch, "failed", "failed", type(exc).__name__)
            return "failed"
        self._backoff.pop(watch.name, None)
        late = previous is not None or started - due > timedelta(minutes=15)
        status = "caught_up" if late else "ok"
        self._save(watch.name, key, started, status)
        self._log(watch, status, "ok", None)
        return status

    def _back_off(self, watch, key):
        """Wait 1, 2, 4 ... up to 30 minutes before trying this due slot again."""
        slot, attempts, _ = self._backoff.get(watch.name, (key, 0, None))
        attempts = attempts if slot == key else 0
        self._backoff[watch.name] = (key, attempts + 1, self.clock() + timedelta(minutes=min(2 ** attempts, 30)))

    def overdue(self, watches, max_age=timedelta(hours=26)) -> list[str]:
        """Dead-man check: critical watches with no successful run within max_age."""
        cutoff = (self.clock() - max_age).astimezone(ZoneInfo("UTC")).isoformat()
        return [
            w.name for w in watches
            if w.critical and not self.db.query(
                "SELECT 1 FROM watch_runs WHERE watch_name = ? AND status IN ('ok', 'caught_up') "
                "AND scheduled_for_utc >= ?", (w.name, cutoff),
            )
        ]

    def _status(self, name, key):
        sql = "SELECT status FROM watch_runs WHERE watch_name = ? AND scheduled_for_utc = ?"
        rows = self.db.query(sql, (name, key))
        return rows[0]["status"] if rows else None

    def _save(self, name, key, started, status):
        finished = self.clock().isoformat() if started else None
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO watch_runs VALUES (?,?,?,?,?)",
                (name, key, started.isoformat() if started else None, finished, status),
            )

    def _log(self, watch, status, outcome, failure):
        self.ledger.append(
            run_id=f"watch:{watch.name}", task_name=watch.name, operation="scheduled_run", tier=0,
            data_classification="local_only", outcome=outcome, failure_code=failure, summary=status,
        )


def default_m1_jobs(ledger: Ledger, watches) -> dict:
    """Safe local-only M1 watch callbacks (no live connectors or external network)."""
    from core.health import oauth_status

    def _oauth_watch():
        lines = oauth_status(utcnow())
        summary = "; ".join(f"{level}: {msg}" for level, msg in lines)
        ledger.append(
            run_id="watch:oauth_health_watch", task_name="oauth_health_watch", operation="health_check",
            tier=0, data_classification="local_only", outcome="ok", summary=summary,
        )

    def _noop_local(name: str):
        def _run():
            ledger.append(
                run_id=f"watch:{name}", task_name=name, operation="local_noop",
                tier=0, data_classification="local_only", outcome="ok",
                summary="m1_pre_connector_noop",
            )
        return _run

    jobs = {}
    for watch in watches:
        jobs[watch.name] = _oauth_watch if watch.name == "oauth_health_watch" else _noop_local(watch.name)
    return jobs


def build_scheduler(
    *, db_path=None, watches_path=None, kill_switch_path=None, gpu_lock=None, jobs=None, clock=utcnow
) -> tuple[Scheduler, list[Watch], dict]:
    """Build a supervised scheduler with configured watches and local jobs."""
    from core.cache import Cache
    from core.config import ROOT, agent_config, load_yaml
    from core.gpu_lock import GpuLock
    from core.ledger import Database
    from core.paths import state_db

    db = Database(db_path or state_db())
    ledger = Ledger(db)
    cache = Cache(db)
    kill_switch = KillSwitch(kill_switch_path) if kill_switch_path is not None else KillSwitch()
    if gpu_lock is None:
        min_free = agent_config().get("gpu", {}).get("min_free_mib", 8000)
        gpu_lock = GpuLock(min_free_mib=min_free)
    zone, watches = load_watches(load_yaml(watches_path or (ROOT / "config/watches.yaml")))
    scheduler = Scheduler(cache, ledger, kill_switch, gpu_lock, zone, clock=clock)
    active_jobs = jobs if jobs is not None else default_m1_jobs(ledger, watches)
    return scheduler, watches, active_jobs


def run_once(
    *, db_path=None, watches_path=None, kill_switch_path=None, gpu_lock=None, jobs=None, clock=utcnow
) -> dict[str, str]:
    """Run one supervised scheduler pass using configured watches and local state."""
    scheduler, watches, active_jobs = build_scheduler(
        db_path=db_path, watches_path=watches_path, kill_switch_path=kill_switch_path,
        gpu_lock=gpu_lock, jobs=jobs, clock=clock,
    )
    return scheduler.run_due(watches, active_jobs)


def main(argv=None) -> int:
    import argparse
    import json
    import signal
    import sys
    import time as time_mod

    parser = argparse.ArgumentParser(description="Run Offline Tokenator supervised watch scheduler.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="Run a single due-watch pass and exit (default).")
    mode.add_argument("--loop", action="store_true", help="Poll watches continuously until SIGINT/SIGTERM.")
    parser.add_argument("--interval-seconds", type=int, default=60, help="Sleep interval for --loop (min 5s).")
    args = parser.parse_args(argv)

    if args.loop and args.interval_seconds < 5:
        print("interval-seconds must be >= 5", file=sys.stderr)
        return 2

    stop = False

    def _handle_stop(_signum, _frame):
        nonlocal stop
        stop = True

    if args.loop:
        signal.signal(signal.SIGTERM, _handle_stop)
        signal.signal(signal.SIGINT, _handle_stop)

    scheduler, watches, active_jobs = build_scheduler()
    while True:
        results = scheduler.run_due(watches, active_jobs)
        print(json.dumps(results, sort_keys=True), flush=True)
        if not args.loop or stop:
            return 0
        for _ in range(args.interval_seconds):
            if stop:
                return 0
            time_mod.sleep(1)


if __name__ == "__main__":
    raise SystemExit(main())
