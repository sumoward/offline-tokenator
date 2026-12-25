from dataclasses import replace

import pytest

from connectors.mock_connectors import MockCalendar, MockGmail
from core.actions import ActionRequest
from core.canonical import sha256_of


def request(payload=None, action_id="a1", operation="send"):
    return ActionRequest.new(action_id, "gmail", operation, payload or {"to": "x@example.com", "body": "hi"})


def test_hash_ignores_key_order():
    assert sha256_of({"a": 1, "b": 2}) == sha256_of({"b": 2, "a": 1})


def test_payload_changed_after_hashing_is_blocked(gate):
    changed = request()
    changed.payload["to"] = "other@example.com"
    assert gate.execute(changed, MockGmail()).reason == "payload_tampered"


@pytest.mark.parametrize(
    "altered",
    [
        request({"to": "other@example.com", "body": "hi"}),
        request(operation="create_draft"),
        replace(request(), task_name="other", source_refs=("gmail:2",)),
    ],
)
def test_approval_does_not_carry_to_a_different_request(gate, store, altered):
    gate.execute(request(), MockGmail())
    store.decide("a1", "approved", "brian", seen_sha256=store.get("a1")["binding_sha256"])
    mock = MockGmail()
    if altered.operation == "create_draft":
        altered = replace(altered, undo_recipe={"operation": "delete_draft"})
    assert gate.execute(altered, mock).reason == "payload_tampered"
    assert mock.calls == []


def test_edited_approval_binds_the_edited_request(gate, store):
    gate.execute(request(), MockGmail())
    edited = request({"to": "x@example.com", "body": "edited"})
    store.decide("a1", "edited_and_approved", "brian", seen_sha256=store.get("a1")["binding_sha256"], edited=edited)
    assert gate.execute(request(), MockGmail()).reason == "payload_tampered"
    assert gate.execute(edited, MockGmail()).outcome == "ok"
    assert gate.execute(edited, MockCalendar()).outcome == "blocked"
