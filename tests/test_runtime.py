import base64
import http.client
import json
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
from urllib.parse import urlencode

import pytest
from conftest import ROOT

from connectors.mock_connectors import MockGmail
from core.actions import ActionRequest
from core.approvals import ApprovalStore
from core.cache import Cache
from core.ledger import Database, Ledger
from core.paths import state_db
from core.vault import MemoryBackend, Vault, VaultError
from evals.runner import compare_baseline
from evals.runner import main as run_evals
from ui.monitor_approvals.healthcheck import listeners
from ui.monitor_approvals.server import allowed_hosts, is_private_bind, make_server


def test_ledger_is_append_only_and_tamper_evident(ledger, db, tmp_path):
    for outcome in ("ok", "blocked"):
        ledger.append(run_id="r", task_name="t", operation="o", tier=0, data_classification="local_only",
                      outcome=outcome)
    assert ledger.verify()
    for statement in ("UPDATE ledger_entries SET outcome='ok'", "DELETE FROM ledger_entries"):
        with pytest.raises(sqlite3.IntegrityError):
            db.conn.execute(statement)
    db.conn.execute("DROP TRIGGER ledger_no_update")
    db.conn.execute("UPDATE ledger_entries SET outcome='ok' WHERE id=2")
    assert not ledger.verify()


def test_kill_switch_script_cancels_pending_work(isolated_state):
    db = Database(state_db())
    ApprovalStore(db).submit(ActionRequest.new("a1", "gmail", "send", {}))
    env = {"OFFLINE_TOKENATOR_STATE": str(isolated_state), "PYTHON": sys.executable, "PATH": "/usr/bin:/bin"}
    out = subprocess.run([ROOT / "scripts/kill-switch.sh", "halt"], env=env, capture_output=True, text=True,
                         check=True).stdout
    assert "1 pending action(s) cancelled" in out
    assert ApprovalStore(db).get("a1")["status"] == "halted"
    assert Ledger(db).entries()[-1]["failure_code"] == "halted_by_kill_switch"


def test_vault_is_namespaced_per_connector():
    vault = Vault(MemoryBackend())
    vault.store("gmail", "token", "dummy")

    class NeedsToken(MockGmail):
        secret_names = frozenset({"token"})

    assert NeedsToken(vault=vault).token("token") == "dummy"
    with pytest.raises(VaultError):
        MockGmail(vault=vault).token("token")
    with pytest.raises(VaultError):
        vault.token_getter("calendar", frozenset({"token"}))("token")


def test_connector_refuses_undeclared_operation():
    with pytest.raises(PermissionError):
        MockGmail().invoke("delete_all", {})


def test_cache_round_trip(db):
    cache = Cache(db)
    event = {"id": "e", "calendar_id": "personal", "start": "2027-01-11T09:00:00Z", "end": "2027-01-11T10:00:00Z"}
    cache.put_event(event, "now")
    cache.put_event(event, "later")
    cache.put_message({"id": "m", "received": "now", "from": "a@example.com"}, "now")
    assert cache.events() == [event]


def test_eval_suite_passes_and_is_recorded(capsys):
    assert run_evals(["--suite", "all"]) == 0
    assert "6/6 passed" in capsys.readouterr().out
    assert Ledger(Database(state_db())).entries()[-1]["summary"] == "6/6 passed"


def test_baseline_differences_are_reported(tmp_path):
    case = json.loads((ROOT / "evals/golden/02_calendar_conflicts.json").read_text(encoding="utf-8"))
    path = tmp_path / "b.json"
    path.write_text(json.dumps(case["expected"]))
    assert compare_baseline(case, path) == " (matches baseline)"
    path.write_text(json.dumps({"conflicts": []}))
    assert compare_baseline(case, path) == " (differs from baseline: conflicts)"


@pytest.mark.parametrize(("address", "ok"), [
    ("127.0.0.1", True), ("100.101.1.2", True), ("0.0.0.0", False), ("192.168.1.2", False),
    ("100.128.0.1", False), ("*", False),
])
def test_bind_addresses(address, ok):
    assert is_private_bind(address) is ok


def test_healthcheck_parses_listeners():
    output = "LISTEN 0 5 0.0.0.0:8765 0.0.0.0:*\nLISTEN 0 5 [::]:22 [::]:*\n"
    assert listeners(output, 8765) == ["0.0.0.0"]


def test_monitor_requires_token_host_and_origin(store, ledger, switch):
    with pytest.raises(ValueError):
        make_server("0.0.0.0", 0, store, ledger, switch, "t")
    store.submit(ActionRequest.new("a1", "gmail", "send", {"body": "<script>x</script>"}))
    server = make_server("127.0.0.1", 0, store, ledger, switch, "tok")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host = f"127.0.0.1:{server.server_port}"
    auth = "Basic " + base64.b64encode(b"u:tok").decode()

    def call(method, path, headers, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", server.server_port)
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        return response.status, response.read().decode()

    try:
        assert call("GET", "/", {})[0] == 401
        assert call("GET", "/", {"Authorization": auth, "Host": "evil.test"})[0] == 421
        status, page = call("GET", "/", {"Authorization": auth})
        assert status == 200 and "<script>x" not in page
        form = urlencode({"action_id": "a1", "seen": store.get("a1")["binding_sha256"], "decision": "approved"})
        assert call("POST", "/decide", {"Authorization": auth}, form)[0] == 403
        same_origin = {"Authorization": auth, "Origin": f"http://{host}"}
        assert call("POST", "/decide", same_origin, form)[0] == 303
        assert store.get("a1")["status"] == "approved"
        assert call("POST", "/halt", same_origin, "")[0] == 303
        assert switch.is_active() and store.get("a1")["status"] == "halted"
    finally:
        server.shutdown()
        server.server_close()


def test_monitor_drops_slow_unauthenticated_connections(store, ledger, switch):
    server = make_server("127.0.0.1", 0, store, ledger, switch, "tok", deadline=0.3)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with socket.create_connection(("127.0.0.1", server.server_port), timeout=5) as client:
            client.sendall(b"GET / HTTP/1.1\r\n")
            while client.recv(1024):
                pass
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("command", [["kill-switch.sh", "halt"], ["backup.sh", "--dry-run"], ["healthcheck.sh"]])
def test_scripts_reject_a_relative_state_directory(tmp_path, command):
    env = {"OFFLINE_TOKENATOR_STATE": "rel-state", "PYTHON": sys.executable, "PATH": "/usr/bin:/bin"}
    result = subprocess.run([ROOT / "scripts" / command[0], *command[1:]], cwd=tmp_path, env=env,
                            capture_output=True, text=True)
    assert result.returncode != 0 and "must be an absolute path" in result.stderr
    assert not (tmp_path / "rel-state").exists() and not (ROOT / "rel-state").exists()


def test_backup_fails_without_a_state_database(tmp_path):
    env = {"OFFLINE_TOKENATOR_STATE": str(tmp_path / "none"), "PATH": "/usr/bin:/bin",
           "RESTIC_REPOSITORY": str(tmp_path / "repo"), "RESTIC_PASSWORD_FILE": str(tmp_path / "pw")}
    result = subprocess.run([ROOT / "scripts/backup.sh"], env=env, capture_output=True, text=True)
    assert result.returncode == 1 and "no state database" in result.stderr


@pytest.mark.skipif(not shutil.which("restic"), reason="restic is not installed")
@pytest.mark.parametrize("repository", ["repo", "local:repo"])
def test_backup_resolves_relative_restic_paths_from_the_caller(tmp_path, repository):
    Database(state_db())
    (tmp_path / "pw").write_text("dummy-test-password\n")
    env = {"OFFLINE_TOKENATOR_STATE": str(state_db().parent), "PYTHON": sys.executable, "PATH": "/usr/bin:/bin",
           "HOME": str(tmp_path), "RESTIC_REPOSITORY": repository, "RESTIC_PASSWORD_FILE": "pw"}
    subprocess.run(["restic", "init"], cwd=tmp_path, env=env, check=True, capture_output=True)
    subprocess.run([ROOT / "scripts/backup.sh"], cwd=tmp_path, env=env, check=True, capture_output=True)
    listing = subprocess.run(["restic", "snapshots", "--json"], cwd=tmp_path, env=env, check=True,
                             capture_output=True, text=True).stdout
    assert len(json.loads(listing)) == 1


def test_allowed_hosts_include_the_bare_address_only_on_port_80():
    assert allowed_hosts("127.0.0.1", 80) == {"127.0.0.1", "127.0.0.1:80"}
    assert allowed_hosts("127.0.0.1", 8765) == {"127.0.0.1:8765"}
