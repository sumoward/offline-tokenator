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
| `scripts/healthcheck.sh` | Fails if the monitor port has a public listener |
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
- A connector or scope not listed as reviewed is paused (`needs_review`).
- Mail, the family calendar, vault and personal memory can never use a cloud model route.
- A failing watch does not stop the others.

## Limits of M0

- Requests still declare whether their input is untrusted (default: yes). Live connectors must set it from provenance.
- The ledger is hash-chained and rejects SQL updates and deletes, but it cannot detect removal of its
  newest rows without a head hash stored elsewhere.
- An allowed host can still receive data in a query string.
- Golden tasks score deterministic reference code, not a model, and have no baselines yet.
- The dispatcher records routes only. The vault is not included in backups.
- The GPU lock, OS keyring and Tailscale binding are untested on the target machine.
