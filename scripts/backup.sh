#!/usr/bin/env bash
# Encrypted restic backup of the state database, sign-in dates, memory notes and regressions.
# Real run needs RESTIC_REPOSITORY and RESTIC_PASSWORD_FILE.
# --dry-run backs up into a throwaway encrypted repository and verifies it.
set -euo pipefail
umask 077
caller="$PWD"
cd "$(dirname "$0")/.."
dry_run=0
case "${1:-}" in
  --dry-run) dry_run=1 ;;
  "") : "${RESTIC_REPOSITORY:?set RESTIC_REPOSITORY}" "${RESTIC_PASSWORD_FILE:?set RESTIC_PASSWORD_FILE}" ;;
  *) echo "usage: backup.sh [--dry-run]" >&2; exit 2 ;;
esac

state="${OFFLINE_TOKENATOR_STATE:-$HOME/.local/share/offline-tokenator}"
if [[ "$state" != /* ]]; then
  echo "OFFLINE_TOKENATOR_STATE must be an absolute path, got: $state" >&2
  exit 1
fi
if [ "$dry_run" = 0 ] && [ ! -f "$state/state.db" ]; then
  echo "no state database at $state/state.db; nothing backed up" >&2
  exit 1
fi
command -v restic >/dev/null || { echo "restic is not installed" >&2; exit 1; }
if [ "$dry_run" = 0 ]; then
  # restic runs from the snapshot directory, so anchor local relative paths to the caller.
  case "$RESTIC_REPOSITORY" in
    /* | local:/* | sftp:* | s3:* | b2:* | azure:* | gs:* | swift:* | rest:* | rclone:*) ;;
    local:*) export RESTIC_REPOSITORY="local:$caller/${RESTIC_REPOSITORY#local:}" ;;
    *) export RESTIC_REPOSITORY="$caller/$RESTIC_REPOSITORY" ;;
  esac
  if [[ "$RESTIC_PASSWORD_FILE" != /* ]]; then export RESTIC_PASSWORD_FILE="$caller/$RESTIC_PASSWORD_FILE"; fi
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/snapshot"

"${PYTHON:-python3}" - "$state/state.db" "$work/snapshot/state.db" <<'PY'
import os, sqlite3, sys
source, target = sys.argv[1:]
dst = sqlite3.connect(target)
if os.path.exists(source):
    sqlite3.connect(source).backup(dst)
assert dst.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
PY
if [ -f "$state/oauth_tokens.json" ]; then cp "$state/oauth_tokens.json" "$work/snapshot/"; fi
if [ -d "$state/memory" ]; then cp -R "$state/memory" "$work/snapshot/memory"; fi
if [ -d evals/regressions ]; then cp -R evals/regressions "$work/snapshot/regressions"; fi

if [ "$dry_run" = 1 ]; then
  export RESTIC_REPOSITORY="$work/repo" RESTIC_PASSWORD_FILE="$work/password"
  unset RESTIC_PASSWORD RESTIC_PASSWORD_COMMAND
  head -c 32 /dev/urandom | base64 > "$RESTIC_PASSWORD_FILE"
  restic init >/dev/null
fi

(cd "$work/snapshot" && restic backup --tag offline-tokenator .)
restic check --read-data
if [ "$dry_run" = 1 ]; then echo "dry run ok: encrypted snapshot verified"; fi
