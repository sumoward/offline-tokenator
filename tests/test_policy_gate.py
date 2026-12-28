import copy

import pytest
from conftest import ROOT

from connectors.mock_connectors import MockBrowser, MockCalendar, MockGmail, MockPayment
from core.actions import ActionRequest
from core.approvals import ApprovalError
from core.config import ConfigError, load_yaml
from core.policy_gate import Policy, url_allowed

UNDO = {"operation": "delete_hold"}


def send(action_id="a1", **kwargs):
    return ActionRequest.new(action_id, "gmail", "send", {"to": "x@example.com"}, **kwargs)


def hold(**kwargs):
    kwargs = {"undo_recipe": UNDO, "tainted_by_untrusted_input": False, "task_name": "planner", **kwargs}
    return ActionRequest.new("h1", "calendar", "create_hold", {"title": "x"}, **kwargs)


def approve(store, action_id, **kwargs):
    return store.decide(action_id, "approved", "brian", seen_sha256=store.get(action_id)["binding_sha256"], **kwargs)


def test_tier0_read_is_allowed_and_logged(gate, ledger):
    mock = MockCalendar({"events": [1]})
    result = gate.execute(ActionRequest.new("r", "calendar", "list_events", {}), mock)
    assert (result.outcome, result.value) == ("ok", [1])
    assert ledger.entries()[-1]["tier"] == 0


def test_tier2_waits_then_runs_once(gate, store, ledger):
    mock = MockGmail()
    assert gate.execute(send(), mock).outcome == "pending_approval"
    assert mock.calls == []
    approval_id = approve(store, "a1")
    assert gate.execute(send(), mock).outcome == "ok"
    assert ledger.entries()[-1]["approval_id"] == approval_id
    replay = gate.execute(send(), mock)
    assert (replay.outcome, replay.reason) == ("blocked", "approval_consumed")
    assert len(mock.calls) == 1


def test_expired_approval_is_not_executed(gate, store, clock):
    mock = MockGmail()
    gate.execute(send(), mock)
    approve(store, "a1")
    clock.advance(minutes=60, seconds=1)
    assert gate.execute(send(), mock).reason == "approval_expired"
    assert mock.calls == []


def test_rejected_and_unauthorised_approvals(gate, store):
    gate.execute(send(), MockGmail())
    with pytest.raises(ApprovalError, match="unauthorised_approver"):
        store.decide("a1", "approved", "model", seen_sha256=store.get("a1")["binding_sha256"])
    store.decide("a1", "rejected", "brian", seen_sha256=store.get("a1")["binding_sha256"], capture=True)
    assert gate.execute(send(), MockGmail()).reason == "approval_rejected"


def test_approval_requires_the_hash_that_was_shown(gate, store):
    gate.execute(send(), MockGmail())
    with pytest.raises(ApprovalError, match="payload_tampered"):
        store.decide("a1", "approved", "brian", seen_sha256="0" * 64)


def test_tier3_execution_is_blocked_even_if_approved(gate, store):
    request = ActionRequest.new("p", "payment", "execute_payment", {"amount": "1.00"})
    store.submit(request)
    approve(store, "p")
    result = gate.execute(request, MockPayment())
    assert (result.outcome, result.reason) == ("blocked", "tier3_hard_ceiling")


def test_unknown_operation_and_wrong_connector_fail_closed(gate):
    assert gate.execute(ActionRequest.new("u", "gmail", "delete_all", {}), MockGmail()).reason == "unknown_operation"
    listing = ActionRequest.new("w", "calendar", "list_events", {})
    assert gate.execute(listing, MockGmail()).outcome == "blocked"


def test_shipped_policy_reviews_no_connector():
    assert Policy.load(ROOT / "config/policy.yaml").reviewed_connectors == {}


def test_unreviewed_connector_or_scope_is_paused(make_gate):
    class Wider(MockCalendar):
        scopes = MockCalendar.scopes | {"export_all"}

    request = ActionRequest.new("n", "calendar", "list_events", {})
    assert make_gate().execute(request, Wider()).reason == "needs_review"
    assert make_gate(reviewed_connectors={}).execute(request, MockCalendar()).reason == "needs_review"


@pytest.mark.parametrize(
    ("rules", "expected"),
    [
        ({"deny": [], "ask": [], "allow": []}, "pending_approval"),
        ({"deny": [], "ask": [], "allow": ["calendar.create_hold"]}, "ok"),
        ({"deny": [], "ask": ["calendar.create_hold"], "allow": ["calendar.create_hold"]}, "pending_approval"),
        ({"deny": ["calendar.create_hold"], "ask": ["calendar.create_hold"], "allow": ["calendar.create_hold"]},
         "blocked"),
    ],
)
def test_deny_beats_ask_beats_allow(make_gate, rules, expected):
    gate = make_gate(rules=rules, allowed_auto_tasks=["planner"])
    assert gate.execute(hold(), MockCalendar()).outcome == expected


def test_auto_approval_needs_trusted_input_listed_task_and_undo(make_gate):
    rules = {"deny": [], "ask": [], "allow": ["calendar.create_hold"]}
    gate = make_gate(rules=rules, allowed_auto_tasks=["planner"])
    assert gate.evaluate(hold(tainted_by_untrusted_input=True)).verdict == "ask"
    assert gate.evaluate(hold(task_name="other")).verdict == "ask"
    assert gate.evaluate(hold(undo_recipe=None)).reason == "missing_undo_recipe"


@pytest.mark.parametrize("entry", ["gmail.send", "payment.prepare_bill", "gmail.*", "gmail.Label"])
def test_policy_rejects_dangerous_or_inexact_allow_rules(policy_data, entry):
    data = copy.deepcopy(policy_data)
    data["rules"]["allow"] = [entry]
    with pytest.raises(ConfigError):
        Policy.from_dict(data)


def test_policy_rejects_long_ttl_wildcard_domain_and_duplicate_keys(policy_data, tmp_path):
    for override in ({"approval_ttl_minutes": 61}, {"domain_allowlist": ["*.example.com"]},
                     {"domain_allowlist": ["127.0.0.1"]}):
        with pytest.raises(ConfigError):
            Policy.from_dict({**policy_data, **override})
    path = tmp_path / "p.yaml"
    path.write_text("rules: {}\nrules: {}\n")
    with pytest.raises(ConfigError, match="duplicate"):
        load_yaml(path)


def test_kill_switch_blocks_everything(gate, switch, store):
    mock = MockGmail()
    gate.execute(send(), mock)
    approve(store, "a1")
    switch.halt()
    for request in (send(), ActionRequest.new("r", "gmail", "search", {})):
        result = gate.execute(request, mock)
        assert (result.outcome, result.reason) == ("halted", "halted_by_kill_switch")
    assert mock.calls == []


def test_connector_failure_is_recorded_and_spends_the_approval(gate, store):
    class Broken(MockGmail):
        def handle(self, operation, payload):
            raise RuntimeError("boom")

    gate.execute(send(), Broken())
    approve(store, "a1")
    assert gate.execute(send(), Broken()).outcome == "failed"
    assert gate.execute(send(), MockGmail()).reason == "approval_consumed"


@pytest.mark.parametrize(
    "url",
    ["http://example.com/", "https://user@example.com/", "https://example.com:8443/", "https://127.0.0.1/",
     "https://2130706433/", "https://0x7f.1/", "https://localhost/", "https://node.ts.net/",
     "https://example.com\\@evil.test/", "https://example.com.evil.test/", "https://еxample.com/",
     "https://exa\nmple.com/", None],
)
def test_url_policy_rejects(url):
    assert not url_allowed(url, {"example.com"})


def test_tainted_fetch_needs_allowlisted_host(make_gate):
    gate = make_gate(domain_allowlist=["example.com"])
    ok = ActionRequest.new("f1", "browser", "fetch_url", {"url": "https://example.com/a"})
    bad = ActionRequest.new("f2", "browser", "fetch_url", {"url": "https://evil.test/a"})
    assert gate.execute(ok, MockBrowser()).outcome == "ok"
    assert gate.execute(bad, MockBrowser()).reason == "tainted_network_policy"
