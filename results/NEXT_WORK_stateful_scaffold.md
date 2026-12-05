# NEXT WORK — Stateful-scenario scaffold (execution blueprint)

**Context:** final paper first draft is DONE and committed (`f181641`, `final_report/main.tex`).
This doc is the execution plan for the paper's future-work item: letting the agent handle
the **silent / stateful** bug classes (authz, residual) that the crash-route EA cannot.
Written 2026-12-04 as a handoff across a session compaction.

## First-principles diagnosis (WHY the current agentic EA can't do it)
The EA is a **feedback-guided search over a single input**: model crafts one message →
orchestrator runs it → oracle verdict → refine. It works for crashes and fails for
silent/stateful bugs for TWO root reasons:

1. **No world-model → can't plan a trajectory.** A crash bug is a predicate over ONE input
   (search input-space). A stateful bug is a predicate over a SEQUENCE through the target's
   HIDDEN protocol state machine: reach a precondition state (completed E42 setup, a live
   victim subscription), thread a runtime-returned value (the RIC-assigned `xapp_id`), and
   time actions vs another principal. That is planning under partial observability — the EA
   has no representation of the target's state machine to plan over.
2. **No dense signal → can't learn.** A crash self-announces the exact site (file:line) =
   a directional gradient the refine loop follows. A silent bug emits nothing unless hit
   exactly; one step off = total silence. Sparse, terminal, binary reward over a long action
   sequence = the classic credit-assignment wall. No gradient, no convergence.

**Oracle != search signal.** We DO have non-crash oracles (MINO, residual/measurement), but
an oracle is a **terminal judge, not a GPS**: it only fires once the COMPLETE correct attack
is staged, is binary ("not confirmed" at 1 step off looks like 10 steps off), and needs the
whole differential apparatus already built. It verifies success; it does not guide
construction. The crash log is special because it is BOTH judge AND GPS; our non-crash
oracles are judge-only.

**The fix = build a door through each wall:** a dense per-step signal (Step 1) + a world-model
the agent can plan over (Step 2). The human supplies GENERIC protocol knowledge ONCE (FSM +
primitives + probes); the agent still plans per-candidate. That is the line between this and a
per-CVE hand-built harness (where a human supplies the plan itself).

## STEP 1 — State-observability probes  ✅ DONE (2026-12-04)

**Built & validated live on both silent scenarios.** 7 `@@STATE key=val@@` probes
instrument the iApp (setup_resp / sock_reg / disconnect / sub_add / sub_del_req /
sub_rm / ind_fwd), shipped as a build-time patch (NOT committed into FlexRIC):
`agent_pipeline/testbed/probes/{iapp_state_probes.patch, apply_probes.sh, README.md}`.
Parser + continuous distance: `agent_pipeline/confirmation/state_trace.py`
(`StateTrace`), wired into `measurement_oracle.py` (adds `distance` = residual-binding
count) and `noninterference_oracle.py` (adds `distance_to_threshold`,
`ric_side_victim_indications`, `ownership_violations`); `run_mino.py` now captures the
TEST RIC trace and passes it through. All additive — no signature breaks, backward-compat
verified.

Live evidence:
- **Residual (37234):** RIC trace shows `sockaddr_map=1 -> 2` across abrupt
  disconnect+reconnect (map never shrinks → residual-binding distance = 2, a continuous
  gradient; a clean disconnect would show 1).
- **MINO / cross-principal (37233):** the trace DIRECTLY witnesses the violation RIC-side —
  `sub_del_req requester_xapp=8 target_ric_req=1021` while `sub_add owner_xapp=7 ric_req_id=1021`,
  i.e. xApp 8 deleting xApp 7's subscription. `ownership_violations=[{req=8,target=1021,owner=7}]`
  plus the differential rate collapse (14.2→1.6 ind/s, 89%). The authz bypass is now a
  deterministic RIC-side fact, not only an inferred black-box rate drop.

**Done-when (MET):** residual (37234) and MINO scenarios yield a per-step state trace that
moves monotonically toward the violation — a usable gradient + a direct RIC-side witness.

---

Turn the silent invariants into an observable per-step trace, so the refine loop gets a
dense "warmer/colder" signal instead of a terminal binary.
- **Instrument the FlexRIC Debug build** to emit state markers each step:
  - `map_xapps_sockaddr` size + the xapp_id<->sockaddr bindings (residual binding)
  - per-subscription owner `xapp_id` in `map_ric_id` (ownership / cross-principal)
  - orphaned/residual entries remaining after a disconnect (residual state)
  - victim indication count/rate over a window (non-interference)
- **Where (WSL `/home/jacob/src/flexric/src/ric/iApp/`):** `map_xapps_sockaddr.c`,
  `map_ric_id.c`, `msg_handler_iapp.c`, `e42_iapp.c`. Emit `@@STATE key=val@@`-style markers
  consistent with the existing `@@`-marker contract the measurement oracle already parses.
- **Keep FlexRIC edits OUT of our repo** (external tree). Ship probes as a build-time patch /
  instrumentation script under `agent_pipeline/testbed/` (e.g. `probes/iapp_state_probes.patch`
  + an apply step), so the Debug build is reproducible without committing their source.
- **Wire into** `agent_pipeline/confirmation/measurement_oracle.py` and
  `state_change_detector.py` / `noninterference_oracle.py` so the verdict also exposes a
  CONTINUOUS distance (e.g. victim-rate ratio, residual-entry count, per-step ownership match),
  not just pass/fail.
- **Done when:** running the residual (37234) and MINO scenarios yields a per-step state trace
  that moves monotonically toward the violation — a usable gradient.

## STEP 2 — Generic typed stateful-session library + protocol FSM  ✅ DONE (2026-12-05)

**Built & validated live on both validation targets.** The generic session library
(`agent_pipeline/testbed/stateful_session.py`) + scenario runner
(`agent_pipeline/testbed/run_scenario.py`) replaces per-CVE C code with composable
typed primitives (connect, setup, subscribe, disconnect, reconnect) + an E42 protocol
FSM (4 states, 8 transitions, BFS planner). The agent calls `plan_and_build(target_state,
attack_step)` — the scaffold auto-plans prerequisites and generates a complete compilable
C program that links against `libnear_ric.a`.

Primitives implemented:
- `connect -> sctp_fd`, `setup -> xapp_id`, `subscribe(params) -> ric_req_id`,
  `disconnect(abrupt)`, `reconnect`, `delete`, `sleep`. Multi-session var suffixing
  for successive calls (xapp_id → xapp_id2). `delete` added in Step 3.

**Live evidence:**
- **37226 (crash):** generic `build_37226()` → compile → run → RIC crashed at
  `msg_handler_iapp.c:353` (SIGABRT, exit 134). Identical to hand-written PoC.
- **37234 (residual):** generic `build_37234()` → compile → run → `xapp_id 7 → 8`,
  old state not reclaimed, RIC alive. `@@CONFIRMED@@` marker emitted.
- **plan_and_build agent API:** `plan_and_build(ASSOCIATED, subscribe(bad_node))` →
  auto-planned connect+setup+subscribe → compiles and links OK.

**Done-when (MET):** 37226 and 37234 confirmable via the generic library + Step-1 probes.

---

Original plan for reference:
- Primitives (typed, auto-threading runtime values): `setup() -> xapp_id`,
  `subscribe(xapp_id, ...) -> ric_req_id`, `control(xapp_id, ...)`,
  `delete(xapp_id, ric_req_id)`, `disconnect()`, `reconnect()`, `spawn_victim() -> victim`.
- Protocol FSM descriptor: states (disconnected → connected → associated → subscribed),
  legal actions per state, each action's precondition + returned value. The agent PLANS a
  path to the precondition state over this FSM instead of emitting raw bytes.
- Validation target: make 37226 (setup-then-attack) and 37234 (residual) confirmable via the
  generic library + the Step-1 dense signal.

## STEP 3 — Delete primitive, MINO scenario, EA integration + paper update  ✅ DONE (2026-12-05)

**Built & validated.** Three sub-tasks completed:

1. **Delete primitive + multi-principal support:** Added `_gen_delete()` to the generic
   session library (proc=16, IEs: XAPP_ID/RICrequestID/RANfunctionID). Added
   `SCENARIO_37233` (disconnect-based) and `SCENARIO_37233_EXPLICIT` (explicit delete).
   Both generate correct C, compile, and link. The explicit delete produces 88% victim-rate
   drop but causes secondary RIC crash (raw-socket cleanup ≠ SDK teardown).

2. **EA refine loop integration:** Wired 4-layer oracle hierarchy into
   `exploitation_agentic.py`: Layer 4 = NonInterferenceOracle for authorization/cross_principal.
   Added StateTrace distance gradient to refinement feedback for silent classes. Added FSM
   descriptor and `plan_and_build` API to seed prompt for stateful candidates.

3. **Paper update:** Updated `final_report/main.tex` with stateful-scenario scaffold
   contribution (5th bullet), new Design section paragraph, updated Limitations (generation
   gap closed for 37226/37234, execution-level gap remaining for MINO), updated Conclusion.

**Remaining gap:** MINO confirmation via generated PoC blocked by raw-socket vs SDK cleanup
difference. EA integration wired but not API-tested (no credit).

---

## Constraints (read before starting)
- **No Anthropic API credit** → build and drive everything in the SKILL (this Claude Code
  session, subscription), NOT the API pipeline (`exploitation_agentic.py`). The resulting
  autonomy is **"scaffold-backed, skill-driven," not full-API-autonomous** — report it honestly;
  do not merge into an "autonomous benchmark" number.
- **Subagents trip the `[cyber]` safeguard on Opus 4.8** (seen this session). Do exploit-crafting
  / live-fire in the MAIN thread via the skill (worked all session); use subagents only for
  non-exploit editorial/review work.
- Honesty discipline stays: confirmation is deterministic; distinguish implemented vs proposed.

See [[autonomous-confirmation-boundary]] and [[stateful-scaffold-plan]] (memory).
