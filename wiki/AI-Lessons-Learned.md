# AI lessons learned: Offline Tokenator

Add a short entry when a review or incident teaches something a future session would otherwise repeat.

## Safety
- Enforce ceilings in code, never in prompts. Tiers, payload hashes, approval expiry and the payment ban
  live in `core/`, and the request cannot choose its own tier.
- Switch risky things off by default. Cloud escalation needs both the switch and a spending cap.
- A check that fails should say so. A broken health check shows as FAIL and leaves the halt button usable.

## Public repository
- `.gitignore` is passive. `python -m core.secret_scan` runs in CI and in the tests.
- A scanner must not contain the data it looks for: use generic patterns, never a list of real
  addresses, and never print the matched value. Build test examples from pieces.
- Removing personal data from a branch does not remove it from commits already pushed. Check before pushing.

## State and processes
- A relative state directory gives each process its own kill switch. Require an absolute path.
- A backup that succeeds with nothing to back up is a failure.
- A dead-man check only works if something reads it, so the health check and monitor both do.

## Parsing and memory
- Exact patterns miss reworded input silently. List what looks relevant but did not parse.
- Prefer SQLite FTS5 with pointer demotion to embeddings until there is evidence recall needs more.
  Quote search words so punctuation is not read as query syntax.
