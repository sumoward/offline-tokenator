"""Action requests and the code-owned operation catalog.

The tier comes from the catalog, never from the caller or the model.
"""

from dataclasses import dataclass, field
from fnmatch import fnmatchcase

from core.canonical import sha256_of

OPERATIONS = {
    "calendar.list_events": 0,
    "calendar.create_hold": 1,
    "calendar.delete_hold": 1,
    "calendar.create_event": 2,
    "gmail.search": 0,
    "gmail.read": 0,
    "gmail.label": 1,
    "gmail.archive": 1,
    "gmail.mark_read": 1,
    "gmail.create_draft": 1,
    "gmail.send": 2,
    "browser.fetch_url": 0,
    "browser.submit_form": 2,
    "payment.prepare_bill": 3,
    "payment.execute_payment": 3,
}
NEVER = frozenset({"payment.execute_payment"})
LOCAL_ONLY_SOURCES = ("gmail:*", "calendar:family", "vault:*", "memory:personal/*")


@dataclass(frozen=True)
class ActionRequest:
    action_id: str
    connector: str
    operation: str
    payload: dict
    payload_sha256: str
    task_name: str = "adhoc"
    data_classification: str = "local_only"
    tainted_by_untrusted_input: bool = True
    source_refs: tuple = field(default_factory=tuple)
    undo_recipe: dict | None = None

    @classmethod
    def new(cls, action_id, connector, operation, payload, **kwargs):
        return cls(action_id, connector, operation, payload, sha256_of(payload), **kwargs)

    @property
    def key(self) -> str:
        return f"{self.connector}.{self.operation}"

    def classification(self) -> str:
        sources = [*self.source_refs, f"{self.connector}:"]
        if self.data_classification != "cloud_ok" or not self.source_refs or any(
            fnmatchcase(s, p) for s in sources for p in LOCAL_ONLY_SOURCES
        ):
            return "local_only"
        return "cloud_ok"

    def to_dict(self) -> dict:
        return {
            "action_id": self.action_id, "connector": self.connector, "operation": self.operation,
            "payload": self.payload, "payload_sha256": self.payload_sha256, "task_name": self.task_name,
            "data_classification": self.data_classification,
            "tainted_by_untrusted_input": self.tainted_by_untrusted_input,
            "source_refs": list(self.source_refs), "undo_recipe": self.undo_recipe,
        }

    @classmethod
    def from_dict(cls, data: dict):
        return cls(**{**data, "source_refs": tuple(data["source_refs"])})

    def binding_hash(self) -> str:
        """What an approval is bound to: the whole request, not only the payload."""
        return sha256_of(self.to_dict())
