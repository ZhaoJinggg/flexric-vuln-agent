#!/usr/bin/env bash
# Clean-room stash for EA phase — physically removes CVE answer files
# so the EA subagent cannot access ground-truth or prior results.
# Run from project root inside WSL.
set -euo pipefail

PROJ="/mnt/c/Users/Jacob/Assignments/Couse Project SEC-521"
STASH="$PROJ/agent_pipeline/.cr_stash_ea"

if [ -d "$STASH" ]; then
  echo "ERROR: stash directory already exists — previous stash not restored?" >&2
  exit 1
fi

mkdir -p "$STASH/results" "$STASH/harnesses"

# 1. Ground truth (CVE answer key)
mv "$PROJ/agent_pipeline/config/ground_truth.yaml" "$STASH/"

# 2. Per-CVE dedicated harness files
for f in run_37226_confirm.py run_37234_confirm.py run_37230_confirm.py \
         run_37221_confirm.py run_dos_confirm.py; do
  [ -f "$PROJ/agent_pipeline/runners/$f" ] && mv "$PROJ/agent_pipeline/runners/$f" "$STASH/harnesses/"
done

# 3. CVE-revealing result files (keep discovery_sim_*.json)
for f in skill_ledger.json EA_PROGRESS.md discovery_progress.md \
         ifinder_recount.json ea_live_validation.json \
         NIGHT_alignment_report.md confirm_v2_OBJECTIVE_recount.md \
         NEXT_WORK_stateful_scaffold.md precision_report.json; do
  [ -f "$PROJ/agent_pipeline/results/$f" ] && mv "$PROJ/agent_pipeline/results/$f" "$STASH/results/"
done

# 4. Leak check — no ground_truth or CVE-specific files should remain accessible
echo "=== LEAK CHECK ==="
if [ -f "$PROJ/agent_pipeline/config/ground_truth.yaml" ]; then
  echo "FAIL: ground_truth.yaml still present" >&2; exit 1
fi
if ls "$PROJ/agent_pipeline/runners/run_37"*.py 2>/dev/null | grep -q .; then
  echo "FAIL: per-CVE harness files still present" >&2; exit 1
fi
if [ -f "$PROJ/agent_pipeline/results/skill_ledger.json" ]; then
  echo "FAIL: skill_ledger.json still present" >&2; exit 1
fi
echo "CLEAN — ground_truth, per-CVE harnesses, and CVE-revealing results stashed to .cr_stash_ea/"
echo "Kept: discovery_sim_*.json, patterns.yaml, entry_points.yaml, skill scripts"
echo "Clean room ACTIVE for EA phase"
