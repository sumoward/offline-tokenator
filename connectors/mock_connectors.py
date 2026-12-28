"""Fixture-backed connectors. No network access; writes are only recorded in `calls`."""

from connectors.base import Connector


class MockConnector(Connector):
    def __init__(self, fixtures=None, vault=None):
        super().__init__(vault)
        self.fixtures = fixtures or {}
        self.calls = []

    def handle(self, operation, payload):
        self.calls.append((operation, payload))
        return {"operation": operation, "mock": True}


class MockCalendar(MockConnector):
    name = "calendar"
    scopes = frozenset({"list_events", "create_hold", "delete_hold", "create_event"})

    def handle(self, operation, payload):
        result = super().handle(operation, payload)
        return self.fixtures.get("events", []) if operation == "list_events" else result


class MockGmail(MockConnector):
    name = "gmail"
    scopes = frozenset({"search", "read", "label", "archive", "mark_read", "create_draft", "send"})

    def handle(self, operation, payload):
        result = super().handle(operation, payload)
        return self.fixtures.get("emails", []) if operation in ("search", "read") else result


class MockBrowser(MockConnector):
    name = "browser"
    scopes = frozenset({"fetch_url"})


class MockPayment(MockConnector):
    name = "payment"
    scopes = frozenset({"prepare_bill"})


ALL_MOCKS = (MockCalendar, MockGmail, MockBrowser, MockPayment)

# For tests and evals only. config/policy.yaml ships with nothing reviewed.
MOCKS_REVIEWED = {cls.name: cls.scopes for cls in ALL_MOCKS}
