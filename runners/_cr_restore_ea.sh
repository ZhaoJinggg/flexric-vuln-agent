#!/usr/bin/env bash
# Restore clean-room stash after EA phase.
set -euo pipefail

PROJ="/mnt/c/Users/Jacob/Assignments/Couse Project SEC-521"
STASH="$PROJ/agent_pipeline/.cr_stash_ea"

if [ ! -d "$STASH" ]; then
  echo "ERROR: no stash directory found — nothing to restore" >&2
  exit 1
fi

# 1. Ground truth
mv "$STASH/ground_truth.yaml" "$PROJ/agent_pipeline/config/"

# 2. Per-CVE harnesses
for f in "$STASH/harnesses/"*; do
  [ -f "$f" ] && mv "$f" "$PROJ/agent_pipeline/runners/"
done

# 3. Result files
for f in "$STASH/results/"*; do
  [ -f "$f" ] && mv "$f" "$PROJ/agent_pipeline/results/"
done

rmdir "$STASH/harnesses" "$STASH/results" "$STASH" 2>/dev/null || true

echo "Clean room RESTORED — all stashed files returned"
