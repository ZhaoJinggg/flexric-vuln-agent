# Session Progress — 2026-12-01 (honest record)

Work done this session on the iFinder-style vuln-discovery pipeline for FlexRIC.
Honest status: mechanism-level changes are mostly implemented and validated; several
items are only offline-validated, a few genuinely failed, and quality numbers are
limited by budget. Nothing is overstated below.

## Code changes (committed)
1. **DA/VA structured output** (`agents/base.py` `_run_report_loop`): Discovery and
   Vetting now submit results by CALLING schema-enforced report tools
   (`report_candidate`, `report_vetting_verdict`) instead of free-text JSON parsed by
   regex. Fail-closed (an unreported candidate is UNRESOLVED, never passed through).
2. **VA balanced + batched** (`agents/vetting.py`): replaced the recall-only
   "mark FEASIBLE when unsure" rule with a balanced reachability-based rule; vet in
   batches of 5 (a single 28-candidate prompt exhausted the round budget before the
   model reported).
3. **Stateful refine** (`agents/base.py` `_continue_tool_loop`, threaded into
   `agents/exploitation.py` `_revise_poc`): the external-orchestration refine loop now
   keeps conversation history across revise rounds (iFinder MultiTurnSession-style).
   NOTE: this is the EXTERNAL-orchestration path (not strict iFinder); offline-validated
   only.
4. **Agentic EA** (`agents/exploitation_agentic.py`, NEW): the strict-iFinder EA — the
   model has write_file + run_shell + build_and_run_poc + report_confirmation and drives
   write→compile→run→read-log→revise→self-verdict itself, with a pre-run starter and a
   MeasurementOracle tool for non-crash patterns.
5. **patterns_v2 adopted** (`config/patterns.yaml` converted from
   `config/patterns_v2_proposal.yaml`; old backed up as `patterns_v1_backup_*.yaml`):
   9-pattern taxonomy (A syntactic / B semantic / C resource / **D authorization — our
   addition**). `engine_key()` in `testbed/poc_builder.py` maps new ids (PA2/PB3/PC1/
   PD1-3/PB2) to downstream engine keys; wired into poc_builder, poc_skeletons,
   measurement_oracle, harness.
6. **Experiment model → opus-4-5** (`config/llm_settings.yaml`): iFinder's model.
7. **Per-model cost estimate** (`agents/base.py` `MODEL_PRICING`): fixed a flat
   $2/$10 estimate that overstated haiku ~16-20x. haiku-5-5 = $0.10/$0.50,
   opus-4-5 = $5/$25.
8. **precision_report.py** (`evaluation/`, NEW): distinct-crash-site dedup of results.

## Live validation (this session, ~$5 total real spend)
- **Agentic EA (strict iFinder) runs UNBLOCKED on opus-4-5** — the earlier `[cyber]`
  safeguard blocks were on Claude Code subagent SPAWNS (content-driven), not on the
  pipeline's own API calls. **4/4 crash candidates confirmed** (MIV-007, e59fca0d,
  MOC-002, b03ba9a5) at 3 distinct sites (map_ric_id.c:227, e2ap_msg_dec_asn.c:2704,
  reg_e2_nodes.c:143), ~1 round / ~$0.015 each.
- **5 targeted harnesses re-confirmed** (testbed-only, $0): CVE-2024-34034 (DoS),
  37234 (residual), 37221, 37230, 37233 (MINO: victim 17.6→0.8 ind/s, 96% drop).
- **VA mechanism works** (was 28-unresolved before): batched tool-call VA produces
  clean verdicts (24 feasible / 4 infeasible / 0 unresolved on the old 28, haiku).
- **patterns_v2 end-to-end**: discovery produced 33 candidates under the new taxonomy
  (PB2=9, PB3=12, PC1=4, PD1=4, PD2=1, PD3=3; PA2=0), engine mapping intact.
- **PB2 reg_e2_nodes.c:143** confirmed real via the live RIC crash log.
- crash-site dedup: 26 raw confirmations → **5 distinct findings**.

## Honest gaps / failures (NOT done or NOT working)
- **Agentic EA does NOT confirm DoS**: UA-001 flood PoC exits non-zero (poc_exit=1),
  MeasurementOracle gets no clean markers, no verdict in 12 rounds. DoS still relies on
  `run_dos_confirm.py`. So the agentic EA absorbs CRASH confirmation only, not DoS.
- **The agentic EA's iterate-to-trigger REFINE was never exercised successfully**: the
  4 crash confirms short-circuit on the pre-run starter (1 round, no revision); the only
  truly iterative run (DoS) failed. So the strict-iFinder refine LOOP (multi-round
  revise-until-triggered) is unproven.
- **Stateful refine (external path) not live-validated** — offline only.
- **No new confirmed findings from patterns_v2**: the 33 candidates are UNVETTED /
  UNCONFIRMED; D-class just renames known authorization bugs (37233/34/35); the one
  beyond-CVE finding (reg_e2_nodes) predates patterns_v2.
- **Quality numbers limited to haiku** (PA2=0 missed CVE-37225; VA mis-rejected 37225).
  opus-4-5 VA/discovery would cost ~$20-52/run — over the remaining budget.
- **Ablation table** (plan's primary comparison): deferred to the next report.
- **Deck rebuild**: deferred until all pipeline problems are done.
- `MINO` confirmed but NOT integrated into the automated loop (separate run_mino.py).

## Model/cost facts (corrected)
- haiku-5-5 $0.10/$0.50, opus-4-5 $5/$25, sonnet-5-5 $2/$10 (authoritative).
- Source-heavy runs (discovery/VA): ~$1 on haiku, ~$20-52 on opus-4-5.
- Agentic EA (pre-run): ~$0.015/crash candidate on opus-4-5 (tiny token count).
