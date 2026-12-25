"""Append-only SQLite action ledger with a hash chain.

Triggers block UPDATE and DELETE through SQL, and verify() detects rows edited
by other means. Truncation of the newest rows is only detectable against a head
hash kept elsewhere, such as a backup.
"""

import sqlite3
import threading
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from core.canonical import sha256_of

FIELDS = (
    "ts_utc", "run_id", "task_name", "connector", "operation", "tier", "data_classification",
    "model_used", "dispatch_mode", "input_tokens", "output_tokens", "cost_usd", "latency_ms",
    "approval_id", "outcome", "failure_code", "summary",
)
OUTCOMES = ("ok", "blocked", "failed", "halted", "pending_approval")
DISPATCH_MODES = ("deterministic", "single_local", "pi_swarm_lead3", "cloud_escalated")

SCHEMA = """
CREATE TABLE IF NOT EXISTS ledger_entries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts_utc TEXT NOT NULL,
  run_id TEXT NOT NULL,
  task_name TEXT NOT NULL,
  connector TEXT,
  operation TEXT NOT NULL,
  tier INTEGER NOT NULL,
  data_classification TEXT NOT NULL,
  model_used TEXT NOT NULL,
  dispatch_mode TEXT NOT NULL,
  input_tokens INTEGER DEFAULT 0,
  output_tokens INTEGER DEFAULT 0,
  cost_usd REAL DEFAULT 0.0,
  latency_ms INTEGER DEFAULT 0,
  approval_id TEXT,
  outcome TEXT NOT NULL,
  failure_code TEXT,
  summary TEXT,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL UNIQUE
);
CREATE TRIGGER IF NOT EXISTS ledger_no_update BEFORE UPDATE ON ledger_entries
BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS ledger_no_delete BEFORE DELETE ON ledger_entries
BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;
"""

GENESIS = "0" * 64


def utcnow() -> datetime:
    return datetime.now(UTC)


class Database:
    def __init__(self, path):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None, timeout=10)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        if str(path) != ":memory:":
            Path(path).chmod(0o600)
        self.lock = threading.RLock()

    @contextmanager
    def transaction(self):
        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield self.conn
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
            self.conn.execute("COMMIT")

    def query(self, sql, params=()):
        with self.lock:
            return self.conn.execute(sql, params).fetchall()


class Ledger:
    def __init__(self, db: Database):
        self.db = db
        with db.lock:
            db.conn.executescript(SCHEMA)

    def append(self, *, check=None, **entry):
        """Add an entry and return its id, unless check fails.

        check runs in the same write transaction. If it returns a failure code, the
        entry is recorded as blocked and that code is returned instead of the id.
        """
        unknown = set(entry) - set(FIELDS)
        if unknown:
            raise ValueError(f"unknown ledger fields: {sorted(unknown)}")
        row = dict.fromkeys(FIELDS)
        row.update(
            ts_utc=utcnow().isoformat(), model_used="none", dispatch_mode="deterministic",
            input_tokens=0, output_tokens=0, cost_usd=0.0, latency_ms=0,
        )
        row.update(entry)
        row["cost_usd"] = float(row["cost_usd"])
        if row["outcome"] not in OUTCOMES:
            raise ValueError(f"invalid outcome: {row['outcome']}")
        if row["dispatch_mode"] not in DISPATCH_MODES:
            raise ValueError(f"invalid dispatch_mode: {row['dispatch_mode']}")
        if row["dispatch_mode"] == "cloud_escalated" and row["model_used"] == "none":
            raise ValueError("cloud escalation must record the model")
        with self.db.transaction() as conn:
            failure = check() if check else None
            if failure:
                row.update(outcome="blocked", failure_code=failure)
            last = conn.execute("SELECT entry_hash FROM ledger_entries ORDER BY id DESC LIMIT 1").fetchone()
            prev = last["entry_hash"] if last else GENESIS
            columns = (*FIELDS, "prev_hash", "entry_hash")
            values = [row[f] for f in FIELDS] + [prev, sha256_of([prev, row])]
            cursor = conn.execute(
                f"INSERT INTO ledger_entries ({','.join(columns)}) VALUES ({','.join('?' * len(columns))})", values
            )
            return failure or cursor.lastrowid

    def entries(self) -> list[dict]:
        return [dict(r) for r in self.db.query("SELECT * FROM ledger_entries ORDER BY id")]

    def verify(self) -> bool:
        prev = GENESIS
        for row in self.entries():
            body = {f: row[f] for f in FIELDS}
            if row["prev_hash"] != prev or row["entry_hash"] != sha256_of([prev, body]):
                return False
            prev = row["entry_hash"]
        return True
