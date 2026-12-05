# results/archive — legacy & scratch outputs

Archived 2026-12-06 while tidying `agent_pipeline/`. These are **superseded or
one-off** result files from the Nov 14 – Dec 2 runs. Nothing current depends on
them. The authoritative live state lives one level up in `results/`:
`skill_ledger.json`, `ifinder_recount.json`, `discovery_progress.md`,
`discovery_sim_*.json`, `vetting_*.json`, `ea_cr_*_results.json`, `scenario_*.json`.

Moved here (not deleted) — restore any with `git mv results/archive/<f> results/`.

## Groups
- **Nov 14–21 legacy testbed/refine/template/hybrid runs**: `honest_ledger*.json`,
  `results_full*.json`, `results_refine*.json`, `results_template_full.json`,
  `results_hybrid_full.json`, `test_*.json`, `precision_eval.json`,
  `crash_37*_result.json`, `dos_34034_result.json`, `state_37234_result.json`,
  `relabel_honest.py`.
- **Dec 1 pilots/experiments**: `fullgen_*.json`, `autonomous_*_test.json`,
  `aligned_*.json`, `agentic_ea_probe.json`, `confirm_v2_feasible.json`,
  `recount_objective.json`, `validate_gating.json`, `verify_*.json`,
  `mino_rerun.json`, `mino_validate.json`, `run_*_confirm_rerun.json`.
- **Dec 2 superseded batch/eval/vetting-scratch**: `autonomous_pd1_e2e.json`,
  `logjudge_tightening_rescore.json`, `mino_percandidate_smoke.json`,
  `vetting_revet*.json`, `vetting_v2_33.json`, `reachfix_PB3-003*.json`,
  `ea_pb*_results.json`, `full_eval_*.json`, `resource_scenario_test.json`.

## Note — legacy script coupling
The retired API pipeline (`agent_pipeline/main.py`, `run_testbed.py`,
`run_testbed_refine.py`, `evaluation/precision_report.py`, and `relabel_honest.py`
which is itself archived) read/write some of these by path — `results_full.json`,
`results_full_raw_testbed.json`, `honest_ledger.json`, `honest_ledger_full.json`,
`results_refine.json`, `honest_ledger_refine.json`. Those scripts still run; they
simply regenerate the file in `results/` on next execution. Archiving them here does
not break anything current (the skill-driven flow does not use them).
