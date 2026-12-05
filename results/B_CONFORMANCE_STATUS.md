# B-conformance status — fixing the clean-room EA deviation from B_DESIGN

**Date:** 2026-12-06
**Trigger:** audit of commit `bbddbb0` (clean-room EA, +10 confirmed) against
`agent_pipeline/B_DESIGN_autonomous_scenario_generation.md`.

## The deviation (what was wrong)

The B scaffold (`generation/scenario_spec.py`, `scenario_runner.py`, `refine_loop.py`,
`run_autonomous.py`) was built in earlier commits, but the +10 clean-room EA run **bypassed
it**: the subagents hand-wrote free-floating `/tmp/poc_*.c` and called `confirm.py`
directly. That violates B §2/§4 ("bounded action space — the model parameterizes a
template, it does not write arbitrary C from scratch"). The API driver `run_autonomous.py`
also pointed at the stale `discovery_v2`/`aligned_full29` candidate set, not the current
clean-room `discovery_sim_*`.

Direction chosen by the user: **change the code so the pipeline truly conforms to B**, with
**both** paths working — the API path for external reproduction, the no-API Claude Code path
here.

## What changed (code)

| file | change |
|---|---|
| `generation/scenario_spec.py` | `ScenarioSpec.from_dict` — deserialize an authored spec JSON back to the typed structure. |
| `generation/scenario_generator.py` | `FileScenarioGenerator` (+ `SpecNotFoundError`) — the **no-API** §6 generator: replays a subagent-authored `ScenarioSpec` JSON through the loop with no model call. |
| `generation/run_autonomous.py` | `--generator {llm,file,mock}`, `--specs-dir`, `--candidates {aligned,sim}`; `_load_sim_candidates` loads the current clean-room set. |
| `generation/specs/` | authored `ScenarioSpec` JSONs (the no-API generator's input) + `README.md`. |
| `generation/tests/test_file_generator.py` | round-trip + FileScenarioGenerator seam test (no testbed). |
| `.claude/skills/flexric-vuln-agent/SKILL.md` | §3.0 — EA now **emits a ScenarioSpec and runs it through the scaffold**; the old `/tmp/poc.c` + `confirm.py` recipe is demoted to the underlying mechanism. |
| `B_DESIGN_...md` §10 | "Realized" note documenting the two generators. |

Both generators feed the **identical** `LiveScenarioRunner → CompositeReachPredicate →
ConfirmationDispatcher.judge_signal` path, so both are B-conformant; only the proposer
differs (API model vs. subagent-authored spec file). Model generates, orchestrator confirms
(§2) is preserved — neither generator judges a verdict.

## What is proven (honest)

- **Unit**: spec round-trip, terse-spec load, `FileScenarioGenerator.propose/refine`,
  `SpecNotFoundError`, sim loader (63 candidates). Existing scaffold tests still pass.
- **Live, no-API, end-to-end** (`--generator file --candidates sim`,
  `results/ea_scaffold_noapi_run.json`): **2/2 confirmed** through the B loop —
  - `PC1-SIM-001` → MeasurementOracle: 50/50 E42 Setup accepted, no cap.
  - `PD3-SIM-002` → MeasurementOracle: residual xapp_id 7→8 after abrupt close.

## What is NOT yet done (explicitly)

- **8 of the +10 are not yet reproduced through the scaffold.** The clean-room EA's original
  `/tmp/poc_*.c` were ephemeral and are gone. Of the remainder:
  - Crash candidates `PB1-SIM-002` (`e2ap_msg_dec_asn.c:685`), `PB1-SIM-008`
    (`msg_handler_ric.c:93`), `PA2-SIM-007` (`assoc_rb_tree.c:457`), `PC1-SIM-005` /
    `PD3-SIM-003` (`near_ric.c:274`) need their bespoke C reconstructed into a spec
    `c_full_source` (the detailed notes in `ea_cr_*.json` are enough to do this), then a
    live re-run.
  - `PD3-SIM-004` (authorization) needs the MINO dual-xApp scenario, which `LiveScenarioRunner`
    routes to the fixed harness; the generated-attacker path is still blocked by the
    `consume_fd` crash (pre-existing, documented in `discovery_progress.md`).
- **The +10 ledger counts are unchanged and still valid.** `skill_ledger.json`,
  `ifinder_recount.json`, and `main.tex` are untouched: those confirmations stand on the
  `confirm.py` path. What is new is that the **B-conformant method now exists and is proven**;
  migrating all +10 onto it is a follow-up (`generation/specs/` + live re-runs), not a recount.

## Reproduce

```bash
# no-API (Claude Code / subscription):
python3 -m agent_pipeline.generation.run_autonomous \
    --generator file --candidates sim --candidate-ids PC1-SIM-001,PD3-SIM-002

# API (external reproduction), same loop:
python3 -m agent_pipeline.generation.run_autonomous \
    --generator llm  --candidates sim --candidate-ids PC1-SIM-001,PD3-SIM-002
```
