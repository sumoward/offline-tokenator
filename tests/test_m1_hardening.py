"""Tests for M1 pre-connector runtime hardening: supervised scheduler, regression replay, and acceptance."""

import json
from datetime import datetime
from zoneinfo import ZoneInfo

from core import acceptance, scheduler
from core.gpu_lock import GpuLock
from core.health import watch_status
from core.ledger import Database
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
