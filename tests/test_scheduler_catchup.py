from datetime import UTC, datetime, time, timedelta
from zoneinfo import ZoneInfo

import pytest
from conftest import ROOT

from core.cache import Cache
from core.config import load_yaml
from core.gpu_lock import GpuLock
from core.scheduler import Scheduler, Watch, load_watches

DUBLIN = ZoneInfo("Europe/Dublin")
RECAP = Watch("morning_recap", time(7, 30), "run_once_if_within_window", time(11, 0), critical=True)
SYNC = Watch("calendar_sync", time(6, 0), "always_catch_up")


@pytest.fixture
def scheduler(db, ledger, switch, clock, tmp_path):
    lock = GpuLock(directory=tmp_path, probe=lambda: 16000)
    return Scheduler(Cache(db), ledger, switch, lock, DUBLIN, clock)


def test_late_wake_inside_window_runs_once(scheduler, clock):
    runs = []
    assert scheduler.run_due([RECAP], {"morning_recap": lambda: runs.append(1)}) == {"morning_recap": "caught_up"}
    assert scheduler.run_due([RECAP], {"morning_recap": lambda: runs.append(1)}) == {"morning_recap": "already_run"}
    assert runs == [1]


def test_wake_after_window_skips(scheduler, clock):
    clock.advance(hours=5)
    assert scheduler.run_due([RECAP], {"morning_recap": pytest.fail}) == {"morning_recap": "missed_skipped"}


def test_always_catch_up_runs_late_and_failures_do_not_stop_others(scheduler, clock, ledger):
    clock.advance(hours=10)

    def boom():
        raise RuntimeError("secret detail")

    results = scheduler.run_due([RECAP, SYNC], {"calendar_sync": boom, "morning_recap": boom})
    assert results == {"morning_recap": "missed_skipped", "calendar_sync": "failed"}
    clock.advance(minutes=1)
    assert scheduler.run_due([SYNC], {"calendar_sync": lambda: None}) == {"calendar_sync": "caught_up"}
    assert "secret detail" not in str(ledger.entries())


def test_failing_job_backs_off_and_starts_afresh_the_next_day(scheduler, clock, ledger):
    calls = []

    def boom():
        calls.append(1)
        raise RuntimeError

    for _ in range(60):
        scheduler.run_due([SYNC], {"calendar_sync": boom})
        clock.advance(minutes=1)
    # Tried at minutes 0, 1, 3, 7, 15 and 31 rather than 60 times.
    assert len(calls) == len(ledger.entries()) == 6
    clock.advance(days=1)
    assert scheduler.run_due([SYNC], {"calendar_sync": boom}) == {"calendar_sync": "failed"}
    clock.advance(minutes=1)
    assert scheduler.run_due([SYNC], {"calendar_sync": lambda: None}) == {"calendar_sync": "caught_up"}


def test_each_halt_is_logged_once_per_watch(scheduler, switch, ledger, clock):
    for _ in range(2):
        switch.halt()
        for _ in range(30):
            assert scheduler.run_due([SYNC], {"calendar_sync": pytest.fail}) == {"calendar_sync": "halted"}
        switch.resume()
        scheduler.run_due([SYNC], {"calendar_sync": lambda: None})
    assert [e["outcome"] for e in ledger.entries()] == ["halted", "ok", "halted"]


def test_kill_switch_halts_scheduled_runs_until_resumed(scheduler, switch, ledger):
    switch.halt()
    assert scheduler.run_due([SYNC], {"calendar_sync": pytest.fail}) == {"calendar_sync": "halted"}
    assert ledger.entries()[-1]["failure_code"] == "halted_by_kill_switch"
    switch.resume()
    assert scheduler.run_due([SYNC], {"calendar_sync": lambda: None})["calendar_sync"] == "caught_up"


def test_busy_gpu_yields_with_backoff(scheduler, clock):
    watch = Watch("recap", time(8, 0), "always_catch_up", needs_gpu=True)
    scheduler.gpu_lock.probe = lambda: None
    job = {"recap": lambda: None}
    assert scheduler.run_due([watch], job)["recap"] == "yielded_gpu"
    assert scheduler.run_due([watch], job)["recap"] == "deferred"
    scheduler.gpu_lock.probe = lambda: 16000
    clock.advance(minutes=1)
    assert scheduler.run_due([watch], job)["recap"] == "caught_up"


def test_interactive_flag_and_held_lock_block_background_jobs(tmp_path):
    lock = GpuLock(directory=tmp_path, probe=lambda: 16000)
    with lock.background() as first, lock.background() as second:
        assert (first, second) == (True, False)
    lock.interactive_flag.touch()
    with lock.background() as free:
        assert not free


def test_dead_man_check(scheduler, clock):
    assert scheduler.overdue([RECAP, SYNC]) == ["morning_recap"]
    scheduler.run_due([RECAP], {"morning_recap": lambda: None})
    assert scheduler.overdue([RECAP]) == []
    clock.advance(days=2)
    assert scheduler.overdue([RECAP]) == ["morning_recap"]


def test_due_time_follows_local_clock_in_summer(scheduler, clock):
    clock.now = datetime(2027, 7, 1, 12, 0, tzinfo=UTC)
    assert scheduler.due_at(SYNC).astimezone(UTC).hour == 5
    clock.now -= timedelta(hours=8)
    assert scheduler.due_at(SYNC).day == 30


def test_shipped_watches_load():
    _, watches = load_watches(load_yaml(ROOT / "config/watches.yaml"))
    assert {w.name for w in watches} >= {"morning_recap", "oauth_health_watch"}
