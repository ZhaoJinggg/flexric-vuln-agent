#!/bin/bash
set -euo pipefail
cd "/mnt/c/Users/Jacob/Assignments/Couse Project SEC-521"
bash agent_pipeline/_cr_stash_ea.sh 2>&1 | tee agent_pipeline/results/cr_backfill_evidence_20261206/01_stash_leakcheck.log
