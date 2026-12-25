"""Connector contract: declared scopes and secrets, and a token getter limited to them.

Connectors are invoked only through core.policy_gate.Gate.execute.
"""

from abc import ABC, abstractmethod


class Connector(ABC):
    name: str
    scopes: frozenset = frozenset()
    secret_names: frozenset = frozenset()

    def __init__(self, vault=None):
        self.token = vault.token_getter(self.name, self.secret_names) if vault else None

    def invoke(self, operation: str, payload: dict):
        if operation not in self.scopes:
            raise PermissionError(f"{self.name} did not declare {operation!r}")
        return self.handle(operation, payload)

    @abstractmethod
    def handle(self, operation: str, payload: dict):
        """Perform one declared operation."""
