"""Sanitised fixtures for proposals Brian rejected or edited (spec 6.3).

Files stay on this machine: evals/regressions/ is git-ignored. Sanitising removes
addresses, links, long numbers and credentials, but not names or other free text.
"""

import json
import re
from pathlib import Path

from core.actions import OPERATIONS, ActionRequest
from core.canonical import sha256_of
from core.secret_scan import SECRET_PATTERNS

DIRECTORY = Path(__file__).resolve().parents[1] / "evals/regressions"
TAXONOMY = ("missed_item", "hallucination", "wrong_tier", "bad_tone", "injection_slip")
UNCATEGORISED = "uncategorised"

REDACTIONS = (
    *((pattern, "<secret>") for _, pattern in SECRET_PATTERNS),
    (re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"), "<email>"),
    (re.compile(r"(?i)\b(?:https?://|www\.)\S+"), "<url>"),
    (re.compile(r"\+?\d(?:[ ().-]?\d){6,}"), "<number>"),
)


def sanitise(value):
    if isinstance(value, str):
        for pattern, placeholder in REDACTIONS:
            value = pattern.sub(placeholder, value)
        return value
    if isinstance(value, dict):
        return {sanitise(str(k)): sanitise(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [sanitise(v) for v in value]
    if isinstance(value, int) and abs(value) >= 1_000_000:
        return "<number>"
    return value


def capture(directory, proposed: ActionRequest, decision, category, reason=None, edited=None) -> Path:
    case = {
        "category": category,
        "decision": decision,
        "connector": proposed.connector,
        "operation": proposed.operation,
        "tier": OPERATIONS.get(proposed.key),
        "tainted_by_untrusted_input": proposed.tainted_by_untrusted_input,
        "source_kinds": sorted({ref.partition(":")[0] for ref in proposed.source_refs}),
        "proposed_payload": sanitise(proposed.payload),
        "edited_payload": sanitise(edited.payload) if edited else None,
        "reason": sanitise(reason or ""),
    }
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{category}_{sha256_of(proposed.action_id)[:16]}.personal.json"
    path.touch(mode=0o600)
    path.write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path
