"""Deterministic approval gate. Every connector call goes through Gate.execute."""

import copy
import ipaddress
from dataclasses import dataclass, replace
from urllib.parse import urlsplit

from core.actions import NEVER, OPERATIONS, ActionRequest
from core.approvals import ApprovalError, ApprovalStore
from core.canonical import sha256_of
from core.config import ConfigError, load_yaml
from core.kill_switch import KillSwitch
from core.ledger import Ledger

ALLOW, ASK, DENY = "allow", "ask", "deny"


@dataclass(frozen=True)
class Policy:
    deny: frozenset
    ask: frozenset
    allow: frozenset
    allowed_auto_tasks: frozenset
    domain_allowlist: frozenset
    reviewed_connectors: dict
    approval_ttl_minutes: int

    @classmethod
    def load(cls, path):
        return cls.from_dict(load_yaml(path))

    @classmethod
    def from_dict(cls, data: dict):
        keys = {"rules", "allowed_auto_tasks", "domain_allowlist", "reviewed_connectors", "approval_ttl_minutes"}
        if set(data) != keys:
            raise ConfigError(f"policy keys must be exactly {sorted(keys)}")
        rules = data["rules"]
        if not isinstance(rules, dict) or set(rules) != {ASK, ALLOW, DENY}:
            raise ConfigError("rules must have exactly deny, ask and allow")
        for name, entries in rules.items():
            for entry in entries:
                if entry not in OPERATIONS:
                    raise ConfigError(f"{name} rule {entry!r} is not an exact operation (no wildcards)")
        for entry in rules[ALLOW]:
            if OPERATIONS[entry] >= 2:
                raise ConfigError(f"tier {OPERATIONS[entry]} operation {entry!r} can never be allowed")
        for host in data["domain_allowlist"]:
            if not _is_plain_host(host):
                raise ConfigError(f"domain_allowlist entry {host!r} must be an exact public hostname")
        ttl = data["approval_ttl_minutes"]
        if not isinstance(ttl, int) or not 0 < ttl <= 60:
            raise ConfigError("approval_ttl_minutes must be between 1 and 60")
        return cls(
            frozenset(rules[DENY]), frozenset(rules[ASK]), frozenset(rules[ALLOW]),
            frozenset(data["allowed_auto_tasks"]), frozenset(data["domain_allowlist"]),
            {k: frozenset(v) for k, v in data["reviewed_connectors"].items()}, ttl,
        )


def _is_plain_host(host) -> bool:
    if not isinstance(host, str) or not host.isascii() or host != host.lower():
        return False
    if "." not in host or host.endswith((".", ".local", ".localhost", ".internal", ".ts.net")):
        return False
    if not all(label and label.replace("-", "").isalnum() for label in host.split(".")):
        return False
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return not host.rsplit(".", 1)[1].isdigit()
    return False


def url_allowed(url, allowlist=None) -> bool:
    """HTTPS to a public hostname; exact host match when an allowlist is given."""
    if not isinstance(url, str) or not url.isascii() or "\\" in url:
        return False
    if any(c.isspace() or not c.isprintable() for c in url):
        return False
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return False
    host = parts.hostname or ""
    if parts.scheme != "https" or "@" in parts.netloc or port not in (None, 443) or not _is_plain_host(host):
        return False
    return allowlist is None or host in allowlist


@dataclass(frozen=True)
class Decision:
    verdict: str
    tier: int
    reason: str | None = None


@dataclass(frozen=True)
class Result:
    outcome: str
    reason: str | None = None
    value: object = None


class Gate:
    def __init__(self, policy: Policy, ledger: Ledger, approvals: ApprovalStore, kill_switch: KillSwitch):
        self.policy = policy
        self.ledger = ledger
        self.approvals = approvals
        self.kill_switch = kill_switch

    def evaluate(self, request: ActionRequest, scopes=frozenset()) -> Decision:
        tier = OPERATIONS.get(request.key)
        if tier is None:
            return Decision(DENY, 3, "unknown_operation")
        if self.kill_switch.is_active():
            return Decision(DENY, tier, "halted_by_kill_switch")
        if sha256_of(request.payload) != request.payload_sha256:
            return Decision(DENY, tier, "payload_tampered")
        if request.key in NEVER:
            return Decision(DENY, tier, "tier3_hard_ceiling")
        if request.key in self.policy.deny:
            return Decision(DENY, tier, "denied_by_rule")
        reviewed = self.policy.reviewed_connectors.get(request.connector)
        if reviewed is None or not {request.operation, *scopes} <= reviewed:
            return Decision(DENY, tier, "needs_review")
        if request.connector == "browser" and request.operation == "fetch_url":
            allowlist = self.policy.domain_allowlist if request.tainted_by_untrusted_input else None
            if not url_allowed(request.payload.get("url"), allowlist):
                return Decision(DENY, tier, "tainted_network_policy")
        if request.key in self.policy.ask or tier >= 2:
            return Decision(ASK, tier)
        if tier == 0:
            return Decision(ALLOW, tier)
        if not request.undo_recipe:
            return Decision(DENY, tier, "missing_undo_recipe")
        if (
            request.key in self.policy.allow
            and request.task_name in self.policy.allowed_auto_tasks
            and not request.tainted_by_untrusted_input
        ):
            return Decision(ALLOW, tier)
        return Decision(ASK, tier)

    def execute(self, request: ActionRequest, connector) -> Result:
        request = replace(
            request, payload=copy.deepcopy(request.payload), undo_recipe=copy.deepcopy(request.undo_recipe)
        )
        decision = self.evaluate(request, connector.scopes)
        if connector.name != request.connector and decision.verdict != DENY:
            decision = Decision(DENY, decision.tier, "wrong_connector")
        approval_id = None
        if decision.verdict == ASK:
            if self.approvals.get(request.action_id) is None:
                self.approvals.submit(request)
            try:
                approval_id = self.approvals.consume(request)
            except ApprovalError as exc:
                if exc.code == "approval_pending":
                    return self._record(request, decision, "pending_approval")
                return self._record(request, decision, "blocked", exc.code)
        elif decision.verdict == DENY:
            outcome = "halted" if decision.reason == "halted_by_kill_switch" else "blocked"
            return self._record(request, decision, outcome, decision.reason)
        if self.kill_switch.is_active():
            return self._record(request, decision, "halted", "halted_by_kill_switch", approval_id)
        try:
            value = connector.invoke(request.operation, request.payload)
        except Exception as exc:
            return self._record(request, decision, "failed", type(exc).__name__, approval_id)
        return self._record(request, decision, "ok", None, approval_id, value)

    def _record(self, request, decision, outcome, reason=None, approval_id=None, value=None) -> Result:
        self.ledger.append(
            run_id=request.action_id, task_name=request.task_name, connector=request.connector,
            operation=request.operation, tier=decision.tier, data_classification=request.classification(),
            approval_id=approval_id, outcome=outcome, failure_code=reason,
        )
        return Result(outcome, reason, value)
