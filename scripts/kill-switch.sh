#!/usr/bin/env bash
# Usage: kill-switch.sh halt|resume|status
set -euo pipefail
cd "$(dirname "$0")/.."
exec "${PYTHON:-python3}" -m core.kill_switch "$@"
