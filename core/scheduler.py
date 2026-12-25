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
        self._gpu_backoff = {}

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
            self._log(watch, "halted", "halted", "halted_by_kill_switch")
            return "halted"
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
        if watch.needs_gpu:
            attempts, retry_at = self._gpu_backoff.get(watch.name, (0, now))
            if now < retry_at:
                return "deferred"
            with self.gpu_lock.background() as free:
                if not free:
                    delay = timedelta(minutes=min(2 ** attempts, 30))
                    self._gpu_backoff[watch.name] = (attempts + 1, now + delay)
                    self._save(watch.name, key, None, "yielded_gpu")
                    self._log(watch, "yielded_gpu", "blocked", "yielded_gpu")
                    return "yielded_gpu"
                self._gpu_backoff.pop(watch.name, None)
                return self._invoke(watch, job, due, key, previous)
        return self._invoke(watch, job, due, key, previous)

    def _invoke(self, watch, job, due, key, previous):
        started = self.clock()
        try:
            if job is None:
                raise LookupError("no job registered")
            job()
        except Exception as exc:
            self._save(watch.name, key, started, "failed")
            self._log(watch, "failed", "failed", type(exc).__name__)
            return "failed"
        late = previous is not None or started - due > timedelta(minutes=15)
        status = "caught_up" if late else "ok"
        self._save(watch.name, key, started, status)
        self._log(watch, status, "ok", None)
        return status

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
