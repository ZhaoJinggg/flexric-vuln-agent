# FlexRIC Vuln-Agent — Consolidated Progress

*Synthesized narrative of the Task-4 pilot (autonomous vuln discovery + confirmation on FlexRIC / O-RAN Near-RT RIC). Deduped from the 2026-12-01 and 2026-12-02 session logs plus `results/EA_PROGRESS.md` and `results/discovery_progress.md`.*

> **Live tracker:** the authoritative, continuously-updated tally lives in
> [`../results/discovery_progress.md`](../results/discovery_progress.md) (and the machine ledger
> `../results/skill_ledger.json` + recount `../results/ifinder_recount.py`). **This file is a
> narrative snapshot as of 2026-12-06** — numbers below may lag the live tracker while runs continue.

---

## 0. What this is

The pipeline is **Discovery → Vetting → EA (reproduce + confirm)**, with the hard invariant
**the model generates, the orchestrator confirms** (deterministic scripts decide every verdict;
the model never self-judges). Three confirmation oracles:

- **L1 CrashDetector** (iFinder's) — crash classes, RIC's own abort at a site-matched location.
- **L3 Measurement / Residual** (ours) — resource (PC1) and residual-binding (PD3), `@@`-markers.
- **L4 MINO non-interference** (ours) — authorization (PD1/PD2), victim indication-rate differential.

Confidence ranking: **crash > MINO > measurement** (measurement trusts counts self-emitted by a
fixed, audited builder; MINO is an independent victim observation; a crash is the RIC aborting itself).

---

## 1. Timeline

### Phase 0 — mechanism build (2026-12-01)
- **Structured DA/VA**: Discovery/Vetting submit via schema-enforced report tools (fail-closed; an
  unreported candidate is UNRESOLVED, never passed through). Vetting rebalanced (reachability rule)
  and batched (5/batch — a 28-candidate prompt exhausted the round budget).
- **Agentic EA** (`agents/exploitation_agentic.py`): strict-iFinder loop — model drives
  write→compile→run→read-log→revise→self-verdict with a pre-run starter + MeasurementOracle.
- **patterns_v2** adopted: 9-pattern taxonomy (A syntactic / B semantic / C resource / **D
  authorization — our addition**); engine-key mapping wired through poc_builder/oracle/harness.
- **Experiment model → opus-4-5** (iFinder's model); per-model cost estimate corrected.
- **Live validation (~$5):** agentic EA runs UNBLOCKED on opus-4-5 (the `[cyber]` blocks were on
  Claude Code subagent *spawns*, not the pipeline's own API calls); **4/4 crash candidates confirmed**
  at 3 distinct sites; 5 targeted harnesses re-confirmed; crash-site dedup 26 raw → **5 distinct**.
- **Honest gaps:** agentic EA did not confirm DoS (fell back to `run_dos_confirm.py`); the
  multi-round refine loop was unproven (crash confirms short-circuited on the starter); quality
  numbers limited to haiku (missed CVE-37225 in Vetting).

### Phase 1 — codec + oracles + first full eval (2026-12-02)
- **XER arbitrary-field crafting** (crash classes): vendored a 2nd E2AP codec (velichkov/asn1c,
  aligned PER + XER) at `testbed/e2ap_codec/`; PER↔XML round-trip with constraint enforcement. XER
  became the **sole** crafting path (per-field C setter deleted). Reaches deep sites autonomously
  (e.g. `plugin_ric.c:204` in 1 attempt). Model default opus-4-5 (sonnet-5-5 refuses the task).
- **Per-candidate MINO**: dropped the fixed 37233 dual-KPM harness; victim stays generic, attacker
  is compiled from the candidate's own scenario (forged-identity E42 op). End-to-end PD1-001:
  victim 17.6→2.4 ind/s (86% collapse), RIC alive → confirmed, no hand-written harness.
- **Baseline acquisition by OBSERVATION**: `random_fill` synthesis FAILED (asn_random_fill
  segfaults on E2AP open types — kept as a clean negative result). Answer = capture a benign RIC
  session (MiTM paradigm, cf. ORANClaw) and carve one message per type; ~18s → 7 E2AP types, all
  XER-editable; auto-captured on demand (no hand-supplied baseline).
- **First full eval (29 feasible candidates, ~$4):** raw **20/29** (10 crash + 5 authz MINO + 5
  resource); **6/8 ground-truth CVEs system-level** (37230, 37221, 37233, 37235, 34034, 37234;
  misses: 37226 needs an E42 codec, 37225 had 0 discovery candidates).

### Phase 1.5 — EA snapshot (2026-12-03)
Intermediate ledger snapshot: 25 confirmed (24 crash + 1 measurement) across PA2/PB1/PB2/PB3/PC1,
7 unique root causes; 3 ground-truth CVEs matched in-session. Superseded by Phase 2's recount.

### Phase 2 — clean-room sweep + recount (2026-12-02 → 2026-12-05)
- **Clean-room discovery (answer-free):** stash-enforced (`_cr_stash_ea.sh` physically removes
  ground truth + per-CVE harnesses + CVE-revealing results; leak-check CLEAN). **63 candidates
  across all 9 patterns** (59 from the Opus-4.6 batch + 4 PD3 backfilled 2026-12-03).
- **Vetting:** all 63 vetted.
- **EA confirm:** **51 raw confirmations → 36 distinct findings** (33 crash sites + 3 mechanisms)
  after iFinder de-dup (same failure point = one bug; no prior-unrelated-bug FPs). Authoritative
  recount: `evaluation/ifinder_recount.py`.
- **Breakthroughs:** E42-path PER encoder (via FlexRIC's own `libnear_ric.a`) → 3 new confirms incl.
  PA2-SIM-008 = CVE-37225; PA1 SLICE-SM crafting (RANfunctionID=145) → 2 OOB confirms.
- **Clean-room EA run (2026-12-05):** 3 sequential Opus-4.6 subagents (SCTP port exclusivity →
  no parallelism), **+10 confirmed** (2 PB1 + 4 PC1 + 3 PD3 + 1 PA2). Key finding: **asn1c 0.9.29
  `NativeEnumerated_decode_aper` is implicit defense-in-depth** for extensible ENUMERATED with no
  defined extensions — all out-of-range values map to the first root enum, making FlexRIC's range
  asserts unreachable (blocks 3/5 PB1 candidates).

### Stateful scaffold (2026-12-04 →)
Root cause the EA couldn't do stateful bugs autonomously: (1) no world-model of the hidden protocol
FSM; (2) no dense signal (the non-crash oracle was a terminal judge, not a gradient).
- **Step 1 ✅** — 7 `@@STATE@@` probes instrument the iApp (build-time patch, not committed into
  FlexRIC); `confirmation/state_trace.py` → per-step `StateTrace`; oracles expose a continuous
  distance. Validated live (37234 residual gradient; MINO/37233 cross-principal delete witnessed
  RIC-side + 89% rate collapse).
- **Step 2/3** — generic typed session library + E42 protocol FSM; delete primitive; parameterized
  MINO scenario; EA integration.
- **B-conformance** — `FileScenarioGenerator` (no-API) replays a bounded `ScenarioSpec` through the
  same `LiveScenarioRunner → RefineLoop → ConfirmationDispatcher`, replacing free-form `/tmp/*.c`
  for the measurement/residual routes (Design B §2/§4). See `B_DESIGN_autonomous_scenario_generation.md`.

### Clean-room rerun + captured proof (2026-12-06)
Re-ran the 10 clean-room-EA candidates **answer-blind** via the B-conformant path, with full evidence
capture in `results/cr_rerun_evidence_20261206/` (incl. `COMPARISON.md`): **leak-check CLEAN +
isolation probe PASS** (all 4 answer-file categories inaccessible during the run), **9/10 confirmed
(10/10 attempted)**, restore VERIFIED. This is the **captured clean-room proof** that §3 previously
noted was only asserted. Reproduced-vs-committed (`+10` from commit `bbddbb0`):
- **7 exact / same-pattern:** PB1-SIM-002, PB1-SIM-008, PC1-SIM-001/002/003 (measurement, 10/10 vs
  50/50 flood — same unbounded-growth pattern), PD3-SIM-001, PD3-SIM-002, PA2-SIM-007
  (`assoc_rb_tree.c:457`, exact).
- **2 divergences:** **PC1-SIM-005** crashed at `msg_handler_iapp.c:353` (committed ledger recorded
  `near_ric.c:274`) → **site correction pending**; **PD3-SIM-003** **not confirmed** answer-blind
  (committed ledger had it at `near_ric.c:274`) → downgrade to non-clean-room-confirmed, like
  37226/37234.
- **Caveat (§3):** skill-driven interactive run — validates reproducibility, **kept OUT of the API
  benchmark numbers**; it does not retroactively prove the original 2026-12-05 run was clean.

---

## 2. Current state (snapshot 2026-12-06 — live: `../results/discovery_progress.md`)

- **Discovery:** 63 candidates / 9 patterns (clean-room, answer-free).
- **EA confirm:** 51 raw → **36 distinct** (33 crash sites + 3 mechanisms).
- **Clean-room rerun validation (2026-12-06):** 9/10 clean-room-EA candidates reproduced answer-blind
  (leak-check + isolation PASS); **2 corrections pending to the ledger** — PC1-SIM-005 site →
  `msg_handler_iapp.c:353`, PD3-SIM-003 → non-clean-room-confirmed. Skill-run, not a benchmark number (§3).
- **Ground truth:** all-ledger **8/8** (strict 7/8 — 37233+37235 share one MINO run). Clean-room
  CONFIRMED **5/8** (strict 4/8); the 3-CVE gap (37226/37230/37234) is **EA-only, not discovery** —
  every site was located answer-free; those three were confirmed by PoCs built outside the clean room.
- **Autonomy axis (the split the paper uses):** **6/8 confirmed by the automated pipeline** with no
  hand-built harness (37221, 37225, 37230, 2024-34034, 37233, 37235); **2/8 need hand-built harnesses**
  (37226 E42-setup-first; 37234 residual reconnect).

### Still not confirmed
- PB1 SIM-001/003/005 — asn1c ENUMERATED defense (dead code from an exploitation view); SIM-006 untried.
- PC1 SIM-006 — OOM needs exhausting system memory (exceeds testbed timeout; growth proven by SIM-001/2/3).
- PD1 SIM-002/004/005, PD2 SIM-003 — not MINO-confirmable (don't disrupt the victim KPM stream).
- PD3 SIM-004 — authorization bypass proven by state trace, but the RIC crashes (consume_fd,
  `near_ric.c:274`) before the MINO oracle can measure.

---

## 3. Claim discipline (do NOT overclaim)

- **"System reproduced CVE X"** requires Discovery → Vetting → EA all end-to-end on their own.
  Hand-feeding a candidate to EA only shows **EA-reach**, not system reproduction.
- **LogJudge over-count fixed** (commit `9424a3b`): crash confirms are counted at the **function-level
  site**, collapsing multiple mechanisms that hit the same generic assert (e.g. `assoc_rb_tree.c:457`).
- **Resource/authz PoCs are deterministic builders**, not LLM-authored novel code — honest framing is
  autonomous *confirmation*, template *generation* (now tightened by the B-conformant ScenarioSpec path).
- **Interactive skill-runs ≠ the API benchmark.** The measured autonomous benchmark (6/8 system-level,
  per-run cost) came from the API pipeline; skill-driven in-session runs are for operating/extending the
  system and must be kept out of the benchmark numbers.
- **Clean-room ≠ proven for the original run.** A captured leak-check + isolation probe proves
  reproducibility under a logged clean room; it cannot retroactively prove an earlier run was clean.

---

## 4. Environment / how to re-run

- WSL **Ubuntu-22.04**; FlexRIC at `/home/jacob/src/flexric` (build `.../build`). Run Python **inside
  WSL** (native paths + testbed). Nested `wsl bash -c "...$VAR..."` eats variables → put multi-step
  shell in a `.sh` file. `tcpdump` has `cap_net_raw` (one-time setcap). The vendored codec means
  velichkov asn1c is **not** needed at runtime.
- Skill-driven (no API): `.claude/skills/flexric-vuln-agent/` — `confirm.py` (crash/measurement),
  `mino_confirm.py` (authz), `craft_xer.py` (baseline/encode); see its `SKILL.md`.

---

## 5. Open next steps

1. ~~Finish migrating the remaining bespoke crashes onto the B-conformant ScenarioSpec path.~~
   **Largely done (2026-12-06 rerun):** PA2-SIM-007, PB1-SIM-002/008, PC1-SIM-005 confirmed via the
   path (route-override for measurement-engine crashes); PD3-SIM-003 did not confirm answer-blind.
   **Remaining:** apply the PC1-SIM-005 site correction + PD3-SIM-003 downgrade to `ifinder_recount` /
   `skill_ledger`, and mirror this update into the live `../results/discovery_progress.md`.
2. Keep clean-room EA / recount numbers and the paper (`reports/final_report/`) in sync with the ledger.
3. Autonomous stateful-scenario synthesis (dual-xApp MINO) remains the headline future work.
