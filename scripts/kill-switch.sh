#!/usr/bin/env bash
# Usage: kill-switch.sh halt|resume|status
set -euo pipefail
# A relative state directory means relative to the caller, not the checkout.
if [[ "${OFFLINE_TOKENATOR_STATE:-/}" != /* ]]; then export OFFLINE_TOKENATOR_STATE="$PWD/$OFFLINE_TOKENATOR_STATE"; fi
cd "$(dirname "$0")/.."
exec "${PYTHON:-python3}" -m core.kill_switch "$@"
