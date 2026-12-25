"""Pending-approval queue and single-use, expiring approvals."""

import json
import uuid
from datetime import datetime, timedelta

from core import regressions
from core.actions import OPERATIONS, ActionRequest
from core.canonical import canonical_json
from core.ledger import Database, Ledger, utcnow

APPROVER = "brian"
APPROVING = ("approved", "edited_and_approved")
DECISIONS = (*APPROVING, "rejected")

SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
  action_id TEXT PRIMARY KEY,
  request_json TEXT NOT NULL,
  binding_sha256 TEXT NOT NULL,
  status TEXT NOT NULL,
  approval_id TEXT,
  decided_by TEXT,
  decided_at_utc TEXT,
  expires_at_utc TEXT,
  rejection_reason TEXT,
  capture_as_regression INTEGER NOT NULL DEFAULT 0
);
"""


class ApprovalError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class ApprovalStore:
    def __init__(self, db: Database, ttl_minutes: int = 60, clock=utcnow, regressions_dir=regressions.DIRECTORY):
        self.db = db
        self.ttl = timedelta(minutes=ttl_minutes)
        self.clock = clock
        self.regressions_dir = regressions_dir
        with db.lock:
            db.conn.executescript(SCHEMA)

    def get(self, action_id: str):
        rows = self.db.query("SELECT * FROM approvals WHERE action_id = ?", (action_id,))
        return dict(rows[0]) if rows else None

    def pending(self) -> list[dict]:
        return [dict(r) for r in self.db.query("SELECT * FROM approvals WHERE status = 'pending' ORDER BY action_id")]

    def submit(self, request: ActionRequest) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO approvals (action_id, request_json, binding_sha256, status) "
                "VALUES (?, ?, ?, 'pending')",
                (request.action_id, canonical_json(request.to_dict()), request.binding_hash()),
            )

    def decide(self, action_id, decision, decided_by, *, seen_sha256, edited=None, reason=None, capture=False,
               category=regressions.UNCATEGORISED):
        if decided_by != APPROVER:
            raise ApprovalError("unauthorised_approver")
        if decision not in DECISIONS or (decision == "edited_and_approved") != (edited is not None):
            raise ApprovalError("invalid_decision")
        if edited is not None and edited.action_id != action_id:
            raise ApprovalError("invalid_decision")
        if category not in (*regressions.TAXONOMY, regressions.UNCATEGORISED):
            raise ApprovalError("invalid_decision")
        now = self.clock()
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM approvals WHERE action_id = ?", (action_id,)).fetchone()
            if row is None or row["status"] != "pending":
                raise ApprovalError("not_pending")
            if row["binding_sha256"] != seen_sha256:
                raise ApprovalError("payload_tampered")
            proposed = ActionRequest.from_dict(json.loads(row["request_json"]))
            request = edited or proposed
            approval_id = f"appr_{uuid.uuid4().hex}"
            conn.execute(
                "UPDATE approvals SET status = ?, approval_id = ?, decided_by = ?, decided_at_utc = ?, "
                "expires_at_utc = ?, request_json = ?, binding_sha256 = ?, rejection_reason = ?, "
                "capture_as_regression = ? WHERE action_id = ?",
                (
                    decision, approval_id, decided_by, now.isoformat(), (now + self.ttl).isoformat(),
                    canonical_json(request.to_dict()), request.binding_hash(), reason, int(capture), action_id,
                ),
            )
        if capture and decision != "approved":
            # Written after the commit, so a disk error can never undo a rejection.
            try:
                regressions.capture(self.regressions_dir, proposed, decision, category, reason, edited)
            except OSError as exc:
                raise ApprovalError("regression_capture_failed") from exc
        return approval_id

    def consume(self, request: ActionRequest) -> str:
        """Spend the approval for exactly this request, once. Raises ApprovalError otherwise."""
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM approvals WHERE action_id = ?", (request.action_id,)).fetchone()
            if row is None or row["status"] not in APPROVING:
                status = row["status"] if row else "missing"
                raise ApprovalError(f"approval_{status}")
            if row["binding_sha256"] != request.binding_hash():
                raise ApprovalError("payload_tampered")
            if self.clock() > datetime.fromisoformat(row["expires_at_utc"]):
                raise ApprovalError("approval_expired")
            conn.execute("UPDATE approvals SET status = 'consumed' WHERE action_id = ?", (request.action_id,))
            return row["approval_id"]

    def halt_pending(self, ledger: Ledger) -> int:
        """Cancel everything queued or approved but not yet run."""
        with self.db.transaction() as conn:
            rows = conn.execute(
                "SELECT request_json FROM approvals WHERE status IN ('pending', 'approved', 'edited_and_approved')"
            ).fetchall()
            conn.execute(
                "UPDATE approvals SET status = 'halted' WHERE status IN ('pending', 'approved', 'edited_and_approved')"
            )
        for row in rows:
            request = ActionRequest.from_dict(json.loads(row["request_json"]))
            ledger.append(
                run_id=request.action_id, task_name=request.task_name, connector=request.connector,
                operation=request.operation, tier=OPERATIONS.get(request.key, 3),
                data_classification=request.classification(), outcome="halted", failure_code="halted_by_kill_switch",
            )
        return len(rows)
