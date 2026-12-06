#!/bin/bash
set -euo pipefail
PROJECT="/mnt/c/Users/Jacob/Assignments/Couse Project SEC-521"
EVIDENCE="$PROJECT/agent_pipeline/results/cr_backfill_evidence_20261206"

echo "=== STEP 2a: Move stash out of project tree ==="
mv "$PROJECT/agent_pipeline/.cr_stash_ea" /tmp/cr_stash_ea_hidden
echo "/tmp/cr_stash_ea_hidden" > "$EVIDENCE/02a_stash_path.txt"
echo "Stash moved to /tmp/cr_stash_ea_hidden"

echo ""
echo "=== STEP 2b: Positive isolation probes ==="
echo "--- Probe 1: cat ground_truth.yaml ---"
cat "$PROJECT/agent_pipeline/config/ground_truth.yaml" 2>&1 || true

echo ""
echo "--- Probe 2: cat skill_ledger.json ---"
cat "$PROJECT/agent_pipeline/results/skill_ledger.json" 2>&1 || true

echo ""
echo "--- Probe 3: ls run_37*_confirm.py / run_dos_confirm.py ---"
ls "$PROJECT/agent_pipeline/run_37"*"_confirm.py" "$PROJECT/agent_pipeline/run_dos_confirm.py" 2>&1 || true

echo ""
echo "--- Probe 4: grep for CVE numbers in discovery_sim files ---"
grep -rIl -e 'CVE-2026-372' -e '34034' "$PROJECT/agent_pipeline/results/discovery_sim_"*.json 2>&1 || echo "(no hits)"

echo ""
echo "=== ALL PROBES COMPLETE ==="
