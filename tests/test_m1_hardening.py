"""Tests for M1 pre-connector runtime hardening: supervised scheduler, regression replay, and acceptance."""

import json
import signal
import time
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest

from core import acceptance, config, health, scheduler
from core.gpu_lock import GpuLock
from core.health import watch_status
from core.ledger import Database
from core.policy_gate import Decision
from evals import runner


def test_scheduler_run_once_arms_dead_man(tmp_path):
    db_path = tmp_path / "state.db"
    now = datetime(2026, 12, 27, 9, 30, tzinfo=ZoneInfo("Europe/Dublin"))
    gpu = GpuLock(min_free_mib=8000, directory=tmp_path, probe=lambda: 10000)

    first = scheduler.run_once(
        db_path=db_path,
        kill_switch_path=tmp_path / "KILL",
        gpu_lock=gpu,
        clock=lambda: now,
    )
    assert all(status in ("ok", "caught_up") for status in first.values())

    # Second pass in the same window is idempotent.
    second = scheduler.run_once(
        db_path=db_path,
        kill_switch_path=tmp_path / "KILL",
        gpu_lock=gpu,
        clock=lambda: now,
    )
    assert all(status == "already_run" for status in second.values())

    lines = watch_status(Database(db_path), now)
    assert any(level == "ok" and "critical watches ran" in msg for level, msg in lines)


def test_scheduler_run_once_respects_kill_switch(tmp_path):
    kill_path = tmp_path / "KILL"
    kill_path.write_text("halt\n", encoding="utf-8")
    now = datetime(2026, 12, 27, 9, 30, tzinfo=ZoneInfo("Europe/Dublin"))
    gpu = GpuLock(min_free_mib=8000, directory=tmp_path, probe=lambda: 10000)

    results = scheduler.run_once(
        db_path=tmp_path / "state.db",
        kill_switch_path=kill_path,
        gpu_lock=gpu,
        clock=lambda: now,
    )
    assert all(status == "halted" for status in results.values())


def test_scheduler_cli_rejects_short_interval(capsys):
    code = scheduler.main(["--loop", "--interval-seconds", "1"])
    assert code == 2
    assert "interval-seconds" in capsys.readouterr().err


def test_scheduler_loop_preserves_gpu_backoff(tmp_path, monkeypatch, capsys):
    watches_path = tmp_path / "watches.yaml"
    watches_path.write_text(
        'timezone: UTC\nwatches:\n  recap:\n    at_local: "09:00"\n'
        '    policy: always_catch_up\n    needs_gpu: true\n',
        encoding="utf-8",
    )
    now = datetime(2026, 12, 27, 9, 30, tzinfo=ZoneInfo("UTC"))
    gpu = GpuLock(min_free_mib=8000, directory=tmp_path, probe=lambda: 0)
    build = scheduler.build_scheduler
    monkeypatch.setattr(scheduler, "build_scheduler", lambda: build(
        db_path=tmp_path / "state.db",
        watches_path=watches_path,
        kill_switch_path=tmp_path / "KILL",
        gpu_lock=gpu,
        clock=lambda: now,
    ))
    handlers = {}
    monkeypatch.setattr(signal, "signal", handlers.__setitem__)
    remaining = 6

    def sleep(_seconds):
        nonlocal remaining
        remaining -= 1
        if remaining == 0:
            handlers[signal.SIGTERM](signal.SIGTERM, None)

    monkeypatch.setattr(time, "sleep", sleep)
    assert scheduler.main(["--loop", "--interval-seconds", "5"]) == 0
    assert [json.loads(line) for line in capsys.readouterr().out.splitlines()] == [
        {"recap": "yielded_gpu"}, {"recap": "deferred"},
    ]


def test_regression_replay_passes_checked_in_fixtures():
    paths = runner._regression_paths()
    assert len(paths) >= 2
    for path in paths:
        case = json.loads(path.read_text(encoding="utf-8"))
        assert runner.run_regression(case) == [], path.name


def test_regression_replay_catches_auto_allow_and_secret_leak():
    # A rejected Tier 0 read would auto-allow under policy -> must flag failure.
    auto_allow_case = {
        "category": "wrong_tier",
        "decision": "rejected",
        "connector": "gmail",
        "operation": "search",
        "tier": 0,
        "tainted_by_untrusted_input": False,
        "source_kinds": ["gmail"],
        "proposed_payload": {"query": "synthetic"},
        "edited_payload": None,
        "reason": "synthetic regression test",
    }
    failures = runner.run_regression(auto_allow_case)
    assert any("must not auto-allow" in f for f in failures)

    # A tier mismatch must be caught.
    bad_tier = dict(auto_allow_case, operation="send", tier=0)
    tier_failures = runner.run_regression(bad_tier)
    assert any("OPERATIONS tier" in f for f in tier_failures)


def test_eval_runner_regressions_suite(tmp_path, monkeypatch):
    monkeypatch.setenv("OFFLINE_TOKENATOR_STATE", str(tmp_path))
    assert runner.main(["--suite", "regressions"]) == 0


def test_m1_acceptance_local_gates_pass():
    results = acceptance.run_acceptance(host_checks=False)
    by_name = {name: status for status, name, _ in results}
    assert by_name["private_binding"] == acceptance.PASS
    assert by_name["payment_hard_deny"] == acceptance.PASS
    assert by_name["gpu_lock"] == acceptance.PASS
    assert by_name["supervised_scheduler"] == acceptance.PASS
    assert by_name["regression_replay"] == acceptance.PASS
    assert acceptance.FAIL not in by_name.values()


def test_m1_acceptance_rejects_policy_only_payment_deny(monkeypatch):
    monkeypatch.setattr(acceptance.Gate, "evaluate", lambda self, request: Decision("deny", 3, "needs_review"))
    assert (
        acceptance.FAIL, "payment_hard_deny", "expected tier3_hard_ceiling, got deny (needs_review)",
    ) in acceptance.run_acceptance()


@pytest.fixture
def evening_watches(tmp_path):
    path = tmp_path / "watches.yaml"
    path.write_text(
        'timezone: UTC\nwatches:\n  evening_recap:\n    at_local: "20:00"\n'
        '    policy: run_once_if_within_window\n    window_end_local: "21:00"\n    critical: true\n',
        encoding="utf-8",
    )
    return path


def test_watch_status_reads_custom_watches_path(tmp_path, evening_watches):
    db_path = tmp_path / "state.db"
    now = datetime(2026, 12, 27, 20, 30, tzinfo=ZoneInfo("UTC"))
    assert watch_status(Database(db_path), now, watches_path=evening_watches) == [
        ("WARN", "dead-man: not armed, the scheduler has never run"),
    ]
    assert scheduler.run_once(
        db_path=db_path,
        watches_path=evening_watches,
        kill_switch_path=tmp_path / "KILL",
        gpu_lock=GpuLock(directory=tmp_path, probe=lambda: 0),
        clock=lambda: now,
    ) == {"evening_recap": "caught_up"}
    assert watch_status(Database(db_path), now, watches_path=evening_watches) == [
        ("ok", "dead-man: critical watches ran"),
    ]


@pytest.mark.parametrize("kind", ["evening", "empty", "invalid"])
def test_m1_acceptance_validates_config_but_uses_smoke_watches(tmp_path, evening_watches, monkeypatch, kind):
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    root = config.ROOT
    (config_dir / "policy.yaml").symlink_to(root / "config/policy.yaml")
    (config_dir / "agent.example.yaml").symlink_to(root / "config/agent.example.yaml")
    (tmp_path / "scripts").symlink_to(root / "scripts", target_is_directory=True)
    watch_configs = {
        "evening": evening_watches.read_text(encoding="utf-8"),
        "empty": "timezone: UTC\nwatches: {}\n",
        "invalid": "timezone: UTC\nwatches: []\n",
    }
    (config_dir / "watches.yaml").write_text(watch_configs[kind], encoding="utf-8")
    for module in (config, health, acceptance):
        monkeypatch.setattr(module, "ROOT", tmp_path)

    statuses = {name: (status, detail) for status, name, detail in acceptance.run_acceptance()}
    status, detail = statuses["supervised_scheduler"]
    if kind == "invalid":
        assert status == acceptance.FAIL
        assert detail.startswith("invalid watch configuration:")
    else:
        assert status == acceptance.PASS, detail
