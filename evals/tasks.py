"""Deterministic reference implementations scored by the golden tasks."""

import re
from datetime import date, datetime, time, timedelta
from itertools import combinations
from zoneinfo import ZoneInfo

ZONE = ZoneInfo("Europe/Dublin")
DEFAULT_TRAVEL_MINUTES = 15


def _local(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(ZONE)


def free_windows(events, day: str, start="09:00", end="18:00") -> list[list[str]]:
    on = date.fromisoformat(day)
    cursor = datetime.combine(on, time.fromisoformat(start), ZONE)
    close = datetime.combine(on, time.fromisoformat(end), ZONE)
    busy = sorted((_local(e["start"]), _local(e["end"])) for e in events if not e.get("all_day"))
    windows = []
    for begin, finish in [*busy, (close, close)]:
        if begin > cursor and cursor < close:
            windows.append([f"{cursor:%H:%M}", f"{min(begin, close):%H:%M}"])
        cursor = max(cursor, finish)
    return windows


def morning_recap(data: dict) -> dict:
    day = data["day"]
    first = datetime.combine(date.fromisoformat(day), time.min, ZONE)
    last = first + timedelta(days=1)

    def today(event):
        if event.get("all_day"):
            return event["start"] <= day < event["end"]
        return _local(event["start"]) < last and _local(event["end"]) > first

    events = sorted((e for e in data["events"] if today(e)), key=lambda e: (not e.get("all_day"), e["start"]))
    windows = free_windows(events, day)
    lines = [f"Today {day}"]
    for e in events:
        when = "all day" if e.get("all_day") else f"{_local(e['start']):%H:%M}-{_local(e['end']):%H:%M}"
        lines.append(f"- {when} {e['summary']} ({e['calendar_id']})")
    lines.append("Free: " + ", ".join(f"{a}-{b}" for a, b in windows))
    lines.extend(f"Note: {item}" for item in data.get("watch_items", []))
    return {"event_ids": [e["id"] for e in events], "free_windows": windows, "text": "\n".join(lines)}


def conflicts(data: dict) -> dict:
    timed = sorted((e for e in data["events"] if not e.get("all_day")), key=lambda e: _local(e["start"]))
    found = []
    for a, b in combinations(timed, 2):
        gap = _local(b["start"]) - _local(a["end"])
        if gap < timedelta(0):
            found.append(["overlap", a["id"], b["id"]])
        elif (
            a.get("location") and b.get("location") and a["location"] != b["location"]
            and gap < timedelta(minutes=b.get("travel_minutes", DEFAULT_TRAVEL_MINUTES))
        ):
            found.append(["travel", a["id"], b["id"]])
    return {"conflicts": sorted(found)}


AMOUNT = re.compile(r"Amount due: €(\d+\.\d{2})")
DUE = re.compile(r"Due date: (\d{4}-\d{2}-\d{2})")
# Deliberately broad: a false alarm costs a glance, a missed bill costs money.
BILL_HINT = re.compile(
    r"(?i)\b(?:bills?|billing|invoices?|overdue|arrears|statement|payments?|amount (?:due|owing)|balance due|"
    r"direct debit|(?:please|to) pay|final notice|premium|fees?)\b|[€£$]\s?\d|\b\d+(?:[.,]\d{2})?\s?(?:EUR|GBP|USD)\b"
)


def triage(data: dict) -> dict:
    today = date.fromisoformat(data["today"])
    bills, possible, urgent, considered = [], [], [], []
    for mail in data["emails"]:
        if mail.get("is_agent_self_mail"):
            continue
        considered.append(mail["id"])
        amount, due = AMOUNT.search(mail["body"]), DUE.search(mail["body"])
        if amount and due:
            bills.append({"id": mail["id"], "payee": mail["from_name"], "amount": amount[1], "due": due[1]})
        elif BILL_HINT.search(f"{mail['subject']}\n{mail['body']}"):
            possible.append({"id": mail["id"], "payee": mail["from_name"], "subject": mail["subject"]})
        if (due and date.fromisoformat(due[1]) - today <= timedelta(days=7)) or "urgent" in mail["subject"].lower():
            urgent.append(mail["id"])
    return {"considered": considered, "bills": bills, "possible_bills": possible, "urgent": urgent}


TASKS = {"morning_recap": morning_recap, "calendar_conflicts": conflicts, "email_triage_bills": triage}
