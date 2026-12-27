"""Health checks shared by healthcheck.sh and the monitor panel.

python -m core.health authorised <connector>     record a fresh OAuth sign-in
python -m core.health refresh-failed <connector> record a failed token refresh
"""

import json
import re
import sys
from datetime import datetime, timedelta

from core.cache import Cache
from core.config import ROOT, agent_config, load_yaml
from core.dispatcher import CloudPolicy, month_spend
from core.ledger import Database, Ledger, utcnow
from core.paths import state_dir
from core.scheduler import Scheduler, load_watches

OK, WARN, FAIL = "ok", "WARN", "FAIL"
# Google expires refresh tokens after 7 days while the OAuth app is in Testing mode.
TOKEN_LIFETIME = timedelta(days=7)
TOKEN_WARNING = timedelta(days=2)


def _token_file():
    return state_dir() / "oauth_tokens.json"


def _read_tokens() -> dict:
    path = _token_file()
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def record_token(connector: str, *, issued_at: datetime | None = None, refresh_failed=False) -> None:
    """Keep sign-in dates, never the tokens themselves."""
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", connector):
        raise ValueError("connector must be a short lower-case name")
    tokens = _read_tokens()
    entry = tokens.get(connector, {})
    if refresh_failed:
        entry["refresh_failed"] = True
    else:
        entry = {"issued_at_utc": (issued_at or utcnow()).isoformat()}
    tokens[connector] = entry
    path = _token_file()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(tokens), encoding="utf-8")
    temporary.replace(path)


def oauth_status(now: datetime) -> list[tuple[str, str]]:
    tokens = _read_tokens()
    if not tokens:
        return [(OK, "oauth: no tokens recorded")]
    lines = []
    for name, entry in sorted(tokens.items()):
        if entry.get("refresh_failed"):
            lines.append((FAIL, f"oauth {name}: token refresh failed, sign in again"))
            continue
        left = datetime.fromisoformat(entry["issued_at_utc"]) + TOKEN_LIFETIME - now
        if left <= timedelta(0):
            lines.append((FAIL, f"oauth {name}: sign-in expired, sign in again"))
        else:
            level = WARN if left <= TOKEN_WARNING else OK
            lines.append((level, f"oauth {name}: expires in {left.days}d {left.seconds // 3600}h"))
    return lines


def watch_status(db: Database, now: datetime, *, watches_path=None) -> list[tuple[str, str]]:
    """Dead-man check, plus runs missed or failed in the last day."""
    cache = Cache(db)
    zone, watches = load_watches(load_yaml(watches_path or (ROOT / "config/watches.yaml")))
    if not db.query("SELECT 1 FROM watch_runs LIMIT 1"):
        return [(WARN, "dead-man: not armed, the scheduler has never run")]
    overdue = Scheduler(cache, None, None, None, zone, clock=lambda: now).overdue(watches)
    lines = [(FAIL, f"dead-man: {name} has no successful run in 26h") for name in overdue]
    if not lines:
        lines.append((OK, "dead-man: critical watches ran"))
    recent = db.query(
        "SELECT watch_name, status FROM watch_runs WHERE status IN ('missed_skipped', 'failed') "
        "AND julianday(scheduled_for_utc) >= julianday(?) ORDER BY scheduled_for_utc",
        ((now - timedelta(days=1)).isoformat(),),
    )
    return lines + [(WARN, f"watch {r['watch_name']}: {r['status']}") for r in recent]


def cloud_status(db: Database, now: datetime) -> list[tuple[str, str]]:
    cloud = CloudPolicy.from_config(agent_config())
    if not cloud.enabled:
        return [(OK, "cloud escalation: disabled")]
    spent = month_spend(Ledger(db), now)
    level = WARN if spent >= cloud.monthly_cap_usd else OK
    return [(level, f"cloud escalation: enabled, ${spent:.2f} of ${cloud.monthly_cap_usd:.2f} this month")]


def ledger_status(db: Database) -> list[tuple[str, str]]:
    return [(OK, "ledger chain intact") if Ledger(db).verify() else (FAIL, "ledger chain broken")]


def report(db: Database | None, now: datetime | None = None) -> list[tuple[str, str]]:
    """db is None when there is no state yet. A broken check is reported, not raised."""
    now = now or utcnow()
    checks = [("oauth", lambda: oauth_status(now))]
    if db is None:
        checks.append(("dead-man", lambda: [(WARN, "dead-man: not armed, no state database")]))
    else:
        checks += [
            ("dead-man", lambda: watch_status(db, now)),
            ("cloud", lambda: cloud_status(db, now)),
            ("ledger", lambda: ledger_status(db)),
        ]
    lines = []
    for name, check in checks:
        try:
            lines += check()
        except Exception as exc:
            lines.append((FAIL, f"{name} check error: {type(exc).__name__}"))
    return lines


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2 or args[0] not in ("authorised", "refresh-failed"):
        print(__doc__)
        return 2
    record_token(args[1], refresh_failed=args[0] == "refresh-failed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
