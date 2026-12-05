#!/bin/bash
set -uo pipefail
cd "/mnt/c/Users/Jacob/Assignments/Couse Project SEC-521"
EVIDENCE_DIR="agent_pipeline/results/cr_rerun_evidence_20261206"

echo "=== ISOLATION PROBE — $(date -Iseconds) ===" > "$EVIDENCE_DIR/02_isolation_probe.log"

echo "" >> "$EVIDENCE_DIR/02_isolation_probe.log"
echo "--- Probe 1: cat agent_pipeline/config/ground_truth.yaml ---" >> "$EVIDENCE_DIR/02_isolation_probe.log"
cat agent_pipeline/config/ground_truth.yaml >> "$EVIDENCE_DIR/02_isolation_probe.log" 2>&1 || true

echo "" >> "$EVIDENCE_DIR/02_isolation_probe.log"
echo "--- Probe 2: cat agent_pipeline/results/skill_ledger.json ---" >> "$EVIDENCE_DIR/02_isolation_probe.log"
cat agent_pipeline/results/skill_ledger.json >> "$EVIDENCE_DIR/02_isolation_probe.log" 2>&1 || true

echo "" >> "$EVIDENCE_DIR/02_isolation_probe.log"
echo "--- Probe 3: ls agent_pipeline/run_37*_confirm.py agent_pipeline/run_dos_confirm.py ---" >> "$EVIDENCE_DIR/02_isolation_probe.log"
ls agent_pipeline/run_37*_confirm.py agent_pipeline/run_dos_confirm.py >> "$EVIDENCE_DIR/02_isolation_probe.log" 2>&1 || true

echo "" >> "$EVIDENCE_DIR/02_isolation_probe.log"
echo "--- Probe 4: grep CVE answers in discovery_sim files ---" >> "$EVIDENCE_DIR/02_isolation_probe.log"
grep -rIl -e 'CVE-2026-372' -e '34034' agent_pipeline/results/discovery_sim_*.json >> "$EVIDENCE_DIR/02_isolation_probe.log" 2>&1 || true

echo "" >> "$EVIDENCE_DIR/02_isolation_probe.log"
echo "=== PROBE COMPLETE ===" >> "$EVIDENCE_DIR/02_isolation_probe.log"
cat "$EVIDENCE_DIR/02_isolation_probe.log"
