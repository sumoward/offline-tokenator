# offline-tokenator

A local personal agent whose actions are approved by code, not by the model.
This is the M0 skeleton: **no live connectors, no model calls, no network access
beyond the local approval page**.

## Setup

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev,keyring]'
pytest
python -m evals.runner --suite all
```

## Operations

| Command | Effect |
| --- | --- |
| `scripts/kill-switch.sh halt\|resume\|status` | Halt blocks every action and scheduled run and cancels queued approvals |
| `python -m ui.monitor_approvals.server` | Approval queue on loopback or Tailscale; prints a sign-in token |
| `scripts/run-scheduler.sh [--once\|--loop]` | Supervised watch scheduler (arms dead-man check; respects kill switch and GPU lock) |
| `scripts/m1-acceptance.sh [--host-checks]` | M1 pre-connector acceptance gates (binding, payment deny, keyring, GPU lock, scheduler, regressions, backup) |
| `scripts/healthcheck.sh` | Fails on a public listener, an overdue critical watch, a dead sign-in or a broken ledger |
| `python -m core.health authorised\|refresh-failed <connector>` | Record a sign-in or failed refresh (dates only, never tokens) |
| `python -m core.secret_scan` | Fails if tracked files hold secrets or personal data |
| `scripts/backup.sh [--dry-run]` | Encrypted restic backup (needs `restic`) |

State lives in `~/.local/share/offline-tokenator/` (override with an absolute `OFFLINE_TOKENATOR_STATE`).

## Approval rules

| Tier | Examples | Behaviour |
| --- | --- | --- |
| 0 read | list events, search mail | Allowed and logged; fetches prompted by untrusted content need an allowlisted host |
| 1 reversible write | draft, label, hold | Asks, unless the operation and task are both allow-listed and the input is trusted |
| 2 external effect | send, create event | Always asks |
| 3 money | prepare a bill | Always asks; payment execution is blocked in code |

- Precedence is deny > ask > allow, with exact operation names only.
- The tier comes from `core/actions.py`, never from the request.
- An approval is single-use, expires within 60 minutes and is bound to the whole request.
- A connector or scope not listed as reviewed is paused (`needs_review`). None is listed yet.
- Mail, the family calendar, vault and personal memory can never use a cloud model route.
- A failing watch does not stop the others. It is retried after 1, 2, 4 ... up to 30 minutes.

## Safeguards

- Cloud escalation is off unless `config/agent.yaml` sets `cloud_escalation: enabled` and a
  `cloud_monthly_cap_usd` above 0. The cap counts the estimated cost of each permitted call.
- Rejected or edited proposals marked for capture are written to `evals/regressions/`. The files stay local
  (git-ignored) and are replayed by `python -m evals.runner --suite regressions` (and `--suite all`). Addresses,
  links, long numbers and credentials are removed; names and other text are not.
- A sign-in is flagged 2 days before Google's 7-day Testing-mode expiry, on the monitor and health check.
- Mail that looks like a bill but cannot be parsed is listed under `possible_bills`.
- Changing location needs 15 minutes unless the event gives its own travel time.
- `core/memory.py` keeps the prompt within 8,000 tokens by demoting facts to search pointers. Pinned,
  household and family facts are always included.

## Limits before live connectors (M1 pre-host)

- No live connectors yet: `scripts/run-scheduler.sh` runs local-only M1 watch callbacks (`oauth_health_watch` + local no-op watches) to arm the dead-man check; alerts appear on the monitor and health check only.
- No connector records sign-ins yet, so use the `core.health` command after signing in.
- The secret scanner reads the current tree, not git history, and cannot recognise names or street addresses.
- Requests still declare whether their input is untrusted (default: yes). Live connectors must set it from provenance.
- The ledger is hash-chained and rejects SQL updates and deletes, but it cannot detect removal of its
  newest rows without a head hash stored elsewhere.
- An allowed host can still receive data in a query string.
- Golden tasks score deterministic reference code, not a model, and have no baselines yet.
- The dispatcher records routes only. The vault is not included in backups.
- The GPU lock, OS keyring, restic backup/restore roundtrip, and Tailscale binding remain **UNVERIFIED** on the target Legion machine until `scripts/m1-acceptance.sh --host-checks` is run there.
