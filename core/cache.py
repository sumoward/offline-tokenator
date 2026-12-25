"""Local read-through cache for calendar, mail and watch state."""

import json

from core.ledger import Database

SCHEMA = """
CREATE TABLE IF NOT EXISTS cache_events (
  event_id TEXT PRIMARY KEY, calendar_id TEXT NOT NULL, start_utc TEXT NOT NULL, end_utc TEXT NOT NULL,
  summary TEXT, is_all_day INTEGER DEFAULT 0, raw_json TEXT NOT NULL, synced_at_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cache_messages (
  message_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL, received_utc TEXT NOT NULL, sender TEXT NOT NULL,
  subject TEXT, snippet TEXT, labels_json TEXT NOT NULL, is_agent_self_mail INTEGER DEFAULT 0,
  synced_at_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS watch_runs (
  watch_name TEXT NOT NULL, scheduled_for_utc TEXT NOT NULL, started_at_utc TEXT, finished_at_utc TEXT,
  status TEXT NOT NULL, PRIMARY KEY (watch_name, scheduled_for_utc)
);
"""


class Cache:
    def __init__(self, db: Database):
        self.db = db
        with db.lock:
            db.conn.executescript(SCHEMA)

    def put_event(self, event: dict, synced_at: str) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO cache_events VALUES (?,?,?,?,?,?,?,?)",
                (event["id"], event["calendar_id"], event["start"], event["end"], event.get("summary"),
                 int(event.get("all_day", False)), json.dumps(event), synced_at),
            )

    def put_message(self, message: dict, synced_at: str) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO cache_messages VALUES (?,?,?,?,?,?,?,?,?)",
                (message["id"], message.get("thread_id", message["id"]), message["received"], message["from"],
                 message.get("subject"), message.get("body", "")[:200], json.dumps(message.get("labels", [])),
                 int(message.get("is_agent_self_mail", False)), synced_at),
            )

    def events(self) -> list[dict]:
        rows = self.db.query("SELECT raw_json FROM cache_events ORDER BY start_utc")
        return [json.loads(r["raw_json"]) for r in rows]
