"""Personal memory: FTS5 search and a bounded hot prompt with pointer demotion.

Facts that do not fit the budget become one-line pointers that can be searched
for, rather than disappearing. Pinned, household and family facts are always
inlined, even if they alone exceed the budget. Embeddings are deferred.
"""

import math
import re
from dataclasses import dataclass

from core.ledger import Database, utcnow

PINNED_CATEGORIES = ("household", "family")
PROMOTE_AFTER_HITS = 3
CHARS_PER_TOKEN = 4
HOT_HEADING = "## Hot memory"
POINTER_HEADING = "## Search memory for"

SCHEMA = """
CREATE TABLE IF NOT EXISTS memory_facts (
  fact_id TEXT PRIMARY KEY,
  category TEXT NOT NULL,
  summary TEXT NOT NULL,
  body TEXT NOT NULL,
  citation TEXT NOT NULL,
  pinned INTEGER NOT NULL,
  hits INTEGER NOT NULL DEFAULT 0,
  updated_at_utc TEXT NOT NULL
);
CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(fact_id UNINDEXED, category, summary, body);
"""


def estimate_tokens(text: str) -> int:
    return math.ceil(len(text) / CHARS_PER_TOKEN)


@dataclass(frozen=True)
class HotMemory:
    text: str
    tokens: int
    inlined: tuple
    demoted: tuple
    over_budget: bool


class Memory:
    def __init__(self, db: Database, clock=utcnow):
        self.db = db
        self.clock = clock
        with db.lock:
            db.conn.executescript(SCHEMA)

    def remember(self, fact_id, category, summary, body, citation, pinned=False) -> None:
        if not citation.strip():
            raise ValueError("a memory needs a citation")
        pinned = pinned or category.strip().lower() in PINNED_CATEGORIES
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO memory_facts (fact_id, category, summary, body, citation, pinned, updated_at_utc) "
                "VALUES (?,?,?,?,?,?,?) ON CONFLICT(fact_id) DO UPDATE SET category=excluded.category, "
                "summary=excluded.summary, body=excluded.body, citation=excluded.citation, "
                "pinned=excluded.pinned, updated_at_utc=excluded.updated_at_utc",
                (fact_id, category, summary, body, citation, int(pinned), self.clock().isoformat()),
            )
            conn.execute("DELETE FROM memory_fts WHERE fact_id = ?", (fact_id,))
            conn.execute("INSERT INTO memory_fts VALUES (?,?,?,?)", (fact_id, category, summary, body))

    def search(self, query: str, limit: int = 10) -> list[dict]:
        """Facts containing every word of the query. Each hit raises that fact's priority."""
        # Words are quoted so punctuation is never read as FTS5 query syntax.
        match = " ".join(f'"{word}"' for word in re.findall(r"\w+", query))
        if not match:
            return []
        with self.db.transaction() as conn:
            ids = [row["fact_id"] for row in conn.execute(
                "SELECT fact_id FROM memory_fts WHERE memory_fts MATCH ? ORDER BY bm25(memory_fts) LIMIT ?",
                (match, limit),
            )]
            results = []
            for fact_id in ids:
                conn.execute("UPDATE memory_facts SET hits = hits + 1 WHERE fact_id = ?", (fact_id,))
                results.append(dict(conn.execute("SELECT * FROM memory_facts WHERE fact_id = ?", (fact_id,))
                                    .fetchone()))
        return results

    def hot_memory(self, token_ceiling: int = 8000) -> HotMemory:
        rows = self.db.query(
            "SELECT * FROM memory_facts ORDER BY pinned DESC, hits >= ? DESC, hits DESC, "
            "updated_at_utc DESC, fact_id", (PROMOTE_AFTER_HITS,),
        )
        full = {r["fact_id"]: _line(f"- [{r['fact_id']}] {r['body']} (source: {r['citation']})") for r in rows}
        rest = [r["fact_id"] for r in rows if not r["pinned"]]
        pointers = {r["fact_id"]: _line(f"- {r['fact_id']}: {r['summary']}") for r in rows if not r["pinned"]}
        inlined = [r["fact_id"] for r in rows if r["pinned"]]

        # Every line costs its length plus a newline; both headings are reserved up front.
        budget = token_ceiling * CHARS_PER_TOKEN
        used = len(HOT_HEADING) + len(POINTER_HEADING) + 3 + sum(len(full[i]) + 1 for i in inlined)
        listed = list(rest)
        size = sum(len(pointers[i]) + 1 for i in listed)
        note = ""
        while listed and used + size + len(note) > budget:
            size -= len(pointers[listed.pop()]) + 1
            note = f"- {len(rest) - len(listed)} more facts not listed; search memory"
        used += size + (len(note) + 1 if note else 0)
        if not note:
            for fact_id in rest:
                extra = len(full[fact_id]) - len(pointers[fact_id])
                if used + extra <= budget:
                    used += extra
                    inlined.append(fact_id)

        demoted = [i for i in rest if i not in inlined]
        sections = []
        if inlined:
            sections.append("\n".join([HOT_HEADING, *(full[i] for i in inlined)]))
        lines = [pointers[i] for i in listed if i not in inlined] + ([note] if note else [])
        if lines:
            sections.append("\n".join([POINTER_HEADING, *lines]))
        text = "\n\n".join(sections)
        tokens = estimate_tokens(text)
        return HotMemory(text, tokens, tuple(inlined), tuple(demoted), tokens > token_ceiling)


def _line(text: str) -> str:
    return " ".join(text.split())
