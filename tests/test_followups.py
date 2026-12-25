import json
import shutil
import subprocess
import sys
from datetime import timedelta

import pytest
from conftest import ROOT

from core import health, regressions
from core.actions import ActionRequest
from core.approvals import ApprovalError, ApprovalStore
from core.cache import Cache
from core.config import ConfigError, agent_config
from core.dispatcher import CloudPolicy, EscalationBlocked, dispatch
from core.ledger import Database, Ledger, utcnow
from core.memory import Memory
from core.paths import state_db
from core.secret_scan import forbidden_name, scan_text, scan_tree
from evals.tasks import conflicts, triage
from ui.monitor_approvals.server import render


def mail(body, subject="Hello", **extra):
    return {"id": "m", "from_name": "Sender", "subject": subject, "body": body, **extra}


@pytest.mark.parametrize(("subject", "body"), [
    ("Your invoice", "Attached."),
    ("Hello", "Please pay €40 by Friday."),
    ("Hello", "Total is 40.00 EUR."),
    ("Account", "Your balance due is forty euro."),
    ("Hello", "Amount due: €40.00. Pay soon."),
])
def test_reworded_bills_are_listed_for_checking(subject, body):
    result = triage({"today": "2027-01-10", "emails": [mail(body, subject)]})
    assert result["bills"] == []
    assert [b["id"] for b in result["possible_bills"]] == ["m"]


def test_ordinary_and_self_mail_are_not_possible_bills():
    emails = [mail("A book is due back."), mail("Please pay €4.", is_agent_self_mail=True)]
    assert triage({"today": "2027-01-10", "emails": emails})["possible_bills"] == []


def event(event_id, start, end, **extra):
    return {"id": event_id, "start": f"2027-01-11T{start}:00Z", "end": f"2027-01-11T{end}:00Z", **extra}


@pytest.mark.parametrize(("start", "extra", "clash"), [
    ("10:00", {}, True),
    ("10:14", {}, True),
    ("10:15", {}, False),
    ("10:10", {"travel_minutes": 0}, False),
    ("10:20", {"travel_minutes": 30}, True),
])
def test_default_travel_buffer_is_15_minutes(start, extra, clash):
    events = [event("a", "09:00", "10:00", location="Office"),
              event("b", start, "11:00", location="School", **extra)]
    assert conflicts({"events": events})["conflicts"] == ([["travel", "a", "b"]] if clash else [])


def cloud_request(n=1):
    return ActionRequest.new(f"c{n}", "browser", "fetch_url", {}, source_refs=("web:1",),
                             data_classification="cloud_ok")


def escalate(ledger, cost, cloud=None, n=1):
    return dispatch(cloud_request(n), ledger, mode="cloud_escalated", model="paid", cost_usd=cost, cloud=cloud)


def test_cloud_is_off_in_the_example_config(ledger):
    example = CloudPolicy.from_config({"models": {"cloud_escalation": "disabled", "cloud_monthly_cap_usd": 0}})
    assert CloudPolicy.from_config({}) == example == CloudPolicy()
    with pytest.raises(EscalationBlocked, match="cloud_disabled"):
        escalate(ledger, 0.1, CloudPolicy(monthly_cap_usd=5))
    if not (ROOT / "config/agent.yaml").exists():
        assert CloudPolicy.from_config(agent_config()) == CloudPolicy()
        with pytest.raises(EscalationBlocked, match="cloud_disabled"):
            escalate(ledger, 0.1)


def test_cloud_spending_stops_at_the_monthly_cap(ledger):
    cloud = CloudPolicy(True, 1.0)
    escalate(ledger, 0.6, cloud, 1)
    escalate(ledger, 0.4, cloud, 2)
    for cost in (0.01, 5.0):
        with pytest.raises(EscalationBlocked, match="cloud_spend_cap"):
            escalate(ledger, cost, cloud, 3)
    with pytest.raises(EscalationBlocked, match="cloud_spend_cap"):
        escalate(ledger, 0, CloudPolicy(True, 0), 4)
    assert ledger.entries()[-1]["outcome"] == "blocked" and ledger.verify()
    dispatch(cloud_request(5), ledger)


@pytest.mark.parametrize("cost", [-1.0, float("nan"), float("inf")])
def test_cloud_cost_must_be_a_real_amount(ledger, cost):
    with pytest.raises(ValueError):
        escalate(ledger, cost, CloudPolicy(True, 1.0))


@pytest.mark.parametrize("models", [
    {"cloud_escalation": False}, {"cloud_escalation": "yes"}, {"cloud_monthly_cap_usd": -1},
    {"cloud_monthly_cap_usd": "10"}, {"cloud_monthly_cap_usd": float("inf")},
])
def test_bad_cloud_config_is_refused(models):
    with pytest.raises(ConfigError):
        CloudPolicy.from_config({"models": models})


def submit_mail(store, body):
    store.submit(ActionRequest.new("a1", "gmail", "send", {"to": "someone@example.com", "body": body},
                                   source_refs=("gmail:abc",)))
    return store.get("a1")["binding_sha256"]


def test_rejection_writes_a_sanitised_regression_case(store, tmp_path):
    seen = submit_mail(store, "Call +353 " + "87 123 4567 or see https://example.com/x")
    store.decide("a1", "rejected", "brian", seen_sha256=seen, capture=True, category="bad_tone",
                 reason="wrong person, not someone@example.com")
    [path] = (tmp_path / "regressions").iterdir()
    case = json.loads(path.read_text(encoding="utf-8"))
    assert (case["category"], case["decision"], case["operation"], case["tier"]) == ("bad_tone", "rejected", "send", 2)
    assert case["proposed_payload"] == {"to": "<email>", "body": "Call <number> or see <url>"}
    assert case["source_kinds"] == ["gmail"] and case["reason"] == "wrong person, not <email>"
    assert path.stat().st_mode & 0o077 == 0 and path.name.endswith(".personal.json")


def test_edit_captures_both_versions(store, tmp_path):
    seen = submit_mail(store, "draft")
    edited = ActionRequest.new("a1", "gmail", "send", {"body": "better"})
    store.decide("a1", "edited_and_approved", "brian", seen_sha256=seen, edited=edited, capture=True)
    [path] = (tmp_path / "regressions").iterdir()
    case = json.loads(path.read_text(encoding="utf-8"))
    assert case["edited_payload"] == {"body": "better"} and case["proposed_payload"]["body"] == "draft"


@pytest.mark.parametrize(("decision", "capture"), [("rejected", False), ("approved", True)])
def test_no_regression_case_without_a_captured_correction(store, tmp_path, decision, capture):
    store.decide("a1", decision, "brian", seen_sha256=submit_mail(store, "x"), capture=capture)
    assert not (tmp_path / "regressions").exists()


def test_unknown_category_and_failed_capture(db, tmp_path):
    (tmp_path / "file").write_text("")
    store = ApprovalStore(db, regressions_dir=tmp_path / "file")
    seen = submit_mail(store, "x")
    with pytest.raises(ApprovalError, match="invalid_decision"):
        store.decide("a1", "rejected", "brian", seen_sha256=seen, category="../x")
    with pytest.raises(ApprovalError, match="regression_capture_failed"):
        store.decide("a1", "rejected", "brian", seen_sha256=seen, capture=True)
    assert store.get("a1")["status"] == "rejected"


def test_regressions_directory_is_ignored_by_git():
    path = regressions.DIRECTORY / "bad_tone_0.personal.json"
    assert subprocess.run(["git", "check-ignore", "-q", str(path)], cwd=ROOT).returncode == 0


@pytest.mark.parametrize(("age_days", "level", "text"), [
    (1, "ok", "expires in 6d"), (5, "WARN", "expires in 2d"), (6.5, "WARN", "expires in 0d 12h"),
    (7, "FAIL", "expired"),
])
def test_oauth_expiry_warning(age_days, level, text):
    now = utcnow()
    health.record_token("gmail", issued_at=now - timedelta(days=age_days))
    [(got, message)] = health.oauth_status(now)
    assert got == level and text in message


def test_oauth_refresh_failure_and_reauthorisation():
    assert health.main(["refresh-failed", "gmail"]) == 0
    assert health.oauth_status(utcnow())[0][0] == "FAIL"
    assert health.main(["authorised", "gmail"]) == 0
    assert health.oauth_status(utcnow())[0][0] == "ok"
    with pytest.raises(ValueError):
        health.record_token("../x")


def watch_run(db, name, when, status):
    Cache(db)
    with db.transaction() as conn:
        conn.execute("INSERT INTO watch_runs VALUES (?,?,?,?,?)", (name, when.isoformat(), None, None, status))


def test_dead_man_is_unarmed_until_the_scheduler_runs_then_alerts(db):
    now = utcnow()
    assert health.watch_status(db, now)[0] == ("WARN", "dead-man: not armed, the scheduler has never run")
    watch_run(db, "morning_recap", now - timedelta(hours=2), "ok")
    watch_run(db, "oauth_health_watch", now - timedelta(hours=30), "ok")
    watch_run(db, "gmail_sync", now - timedelta(hours=3), "missed_skipped")
    assert health.watch_status(db, now) == [
        ("FAIL", "dead-man: oauth_health_watch has no successful run in 26h"),
        ("WARN", "watch gmail_sync: missed_skipped"),
    ]


def run_healthcheck(state):
    env = {"OFFLINE_TOKENATOR_STATE": str(state), "PYTHON": sys.executable, "PATH": "/usr/bin:/bin"}
    return subprocess.run([ROOT / "scripts/healthcheck.sh"], env=env, capture_output=True, text=True)


def test_healthcheck_fails_on_dead_man_alert(isolated_state):
    fresh = run_healthcheck(isolated_state)
    assert fresh.returncode == 0 and "not armed" in fresh.stdout
    assert not state_db().exists()
    watch_run(Database(state_db()), "morning_recap", utcnow() - timedelta(days=3), "ok")
    stale = run_healthcheck(isolated_state)
    assert stale.returncode == 1 and "FAIL dead-man: morning_recap" in stale.stdout


def test_monitor_shows_health_panel(store, ledger, switch):
    watch_run(store.db, "morning_recap", utcnow() - timedelta(days=3), "ok")
    health.record_token("gmail", issued_at=utcnow() - timedelta(days=6))
    page = render(store, switch)
    for text in ("<h2>Health</h2>", "FAIL dead-man: morning_recap", "WARN oauth gmail", "ledger chain intact",
                 "cloud escalation:"):
        assert text in page


def test_broken_health_check_does_not_hide_the_halt_button(store, switch, isolated_state):
    isolated_state.mkdir(parents=True, exist_ok=True)
    (isolated_state / "oauth_tokens.json").write_text("not json")
    page = render(store, switch)
    assert "FAIL oauth check error" in page and "Halt everything" in page


# Built from pieces so that this file passes the scanner it tests.
@pytest.mark.parametrize(("text", "rule"), [
    ("-----BEGIN " + "RSA PRIVATE KEY-----", "private-key"),
    ("AKIA" + "A" * 16, "aws-access-key"),
    ("ghp_" + "a1" * 18, "github-token"),
    ("AIza" + "b" * 35, "google-api-key"),
    ("GOCSPX-" + "c" * 28, "google-oauth"),
    ("sk-ant-" + "d" * 30, "llm-api-key"),
    ("pass" + "word = 'hunter2hunter2'", "assigned-secret"),
    ('{"client_secret": ' + '"abcdefgh1234"}', "assigned-secret"),
    ("https://user:" + "pw@host.example.com/", "url-password"),
    ("someone@" + "mail-provider.com", "email-address"),
    ("ring +353 " + "87 123 4567", "phone-number"),
    ("GB82 WEST " + "1234 5698 7654 32", "iban"),
])
def test_scanner_finds_secrets_and_personal_data(text, rule):
    assert rule in [name for _, name in scan_text(text)]


@pytest.mark.parametrize("text", [
    "a@example.com b@sub.example.org c@host.invalid", "token = secrets.token_urlsafe(24)",
    "2027-01-10T08:00:00+00:00", "password: ${PASSWORD}", "GB00 WEST 1234 5698 7654 32",
])
def test_scanner_ignores_placeholders(text):
    assert scan_text(text) == []


def test_scanner_checks_tracked_files_without_printing_matches(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    address = "someone@" + "mail-provider.com"
    (tmp_path / "notes.txt").write_text(f"one\n{address}\n")
    (tmp_path / "state.db").write_bytes(b"\0")
    (tmp_path / "untracked.txt").write_text(address)
    subprocess.run(["git", "add", "notes.txt", "state.db"], cwd=tmp_path, check=True)
    assert scan_tree(tmp_path) == ["notes.txt:2: email-address", "state.db: forbidden-file"]
    assert forbidden_name("a/.env.local") and not forbidden_name(".env.example")


def test_this_repository_is_clean():
    assert scan_tree(ROOT) == []


def fill(memory, count):
    for n in range(count):
        memory.remember(f"f{n:02}", "note", f"summary {n}", "detail " * 20, "test")


def test_memory_demotes_overflow_to_pointers_and_keeps_pinned(db, clock):
    memory = Memory(db, clock)
    memory.remember("bins", "household", "bin day", "Bins go out on Monday", "test")
    fill(memory, 20)
    hot = memory.hot_memory(token_ceiling=300)
    assert hot.inlined[0] == "bins" and hot.demoted and hot.tokens <= 300 and not hot.over_budget
    assert len(hot.inlined) + len(hot.demoted) == 21
    assert all(f"- {fact}: summary" in hot.text for fact in hot.demoted)


def test_memory_counts_unlisted_facts_and_flags_oversized_pins(db, clock):
    memory = Memory(db, clock)
    fill(memory, 40)
    hot = memory.hot_memory(token_ceiling=100)
    assert "more facts not listed" in hot.text and hot.tokens <= 100 and len(hot.demoted) == 40
    memory.remember("fam", "family", "s", "x" * 800, "test")
    hot = memory.hot_memory(token_ceiling=100)
    assert hot.inlined == ("fam",) and hot.over_budget


def test_memory_search_promotes_facts(db, clock):
    memory = Memory(db, clock)
    memory.remember("old", "note", "boiler", "The boiler service is in May. " + "detail " * 20, "test")
    clock.advance(days=1)
    fill(memory, 10)
    assert "old" in memory.hot_memory(token_ceiling=150).demoted
    for _ in range(3):
        assert [f["fact_id"] for f in memory.search('boiler, "May"?')] == ["old"]
    assert "old" in memory.hot_memory(token_ceiling=150).inlined
    assert memory.search("!!!") == []
    memory.remember("old", "note", "boiler", "Moved to June", "test")
    assert memory.search("May") == [] and memory.search("June")[0]["hits"] == 4


def test_memory_requires_a_citation(db):
    with pytest.raises(ValueError):
        Memory(db).remember("a", "note", "s", "b", "  ")
    assert Ledger(db).verify()


def test_scanner_masks_sensitive_file_names(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    address = "someone@" + "mail-provider.com"
    (tmp_path / f"{address}.pem").write_text(f"{address}\n")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    findings = scan_tree(tmp_path)
    assert findings == [f"<tracked file #1>{suffix}" for suffix in
                        (":0: email-address", ": forbidden-file", ":1: email-address")]
    assert "someone" not in str(findings)


@pytest.mark.skipif(not shutil.which("restic"), reason="restic is not installed")
def test_backup_includes_sign_in_dates(tmp_path):
    Database(state_db())
    health.record_token("gmail")
    (tmp_path / "pw").write_text("dummy-test-password\n")
    env = {"OFFLINE_TOKENATOR_STATE": str(state_db().parent), "PYTHON": sys.executable, "PATH": "/usr/bin:/bin",
           "HOME": str(tmp_path), "RESTIC_REPOSITORY": str(tmp_path / "repo"),
           "RESTIC_PASSWORD_FILE": str(tmp_path / "pw")}
    for command in (["restic", "init"], [ROOT / "scripts/backup.sh"]):
        subprocess.run(command, env=env, check=True, capture_output=True)
    restored = subprocess.run(["restic", "dump", "latest", "/oauth_tokens.json"], env=env, check=True,
                              capture_output=True, text=True).stdout
    assert "issued_at_utc" in json.loads(restored)["gmail"]
