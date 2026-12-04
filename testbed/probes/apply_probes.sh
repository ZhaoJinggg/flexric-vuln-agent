#!/bin/bash
# Apply the iApp state-observability probes to an external FlexRIC tree, then
# rebuild the Debug nearRT-RIC. Probes emit @@STATE key=val@@ markers (one per
# protocol step) to the RIC's stdout so the confirmation oracles can read a
# dense per-step state trace instead of only a terminal pass/fail.
#
# The probes are NOT committed into the FlexRIC source tree; they live here as
# a patch and are applied at build time, keeping the external tree clean.
#
# Usage: ./apply_probes.sh [FLEXRIC_SRC]   (default: /home/jacob/src/flexric)
set -e
FLEXRIC_SRC="${1:-/home/jacob/src/flexric}"
HERE="$(cd "$(dirname "$0")" && pwd)"
PATCH="$HERE/iapp_state_probes.patch"

cd "$FLEXRIC_SRC"
if git apply --check "$PATCH" 2>/dev/null; then
  git apply "$PATCH"
  echo "[probes] applied"
elif git apply --reverse --check "$PATCH" 2>/dev/null; then
  echo "[probes] already applied (skipping)"
else
  echo "[probes] ERROR: patch does not apply cleanly against $FLEXRIC_SRC" >&2
  exit 1
fi

cd "$FLEXRIC_SRC/build"
make nearRT-RIC
echo "[probes] rebuilt nearRT-RIC (Debug) with state probes"
