# Discovery + Vetting + EA Progress (Phase 2)

**Started**: 2026-12-02 ~23:30
**Last Updated**: 2026-12-03 (iFinder-aligned recount applied — counts below corrected; authoritative tally: `agent_pipeline/evaluation/ifinder_recount.py`)
**Clean Room**: RESTORED (_cr_restore.sh ran, sim outputs merged)

## Pipeline Summary
- **Discovery (clean-room)**: **63 candidates across all 9 patterns**. 59 from the 2026-12-02 21:40–22:59 Opus 4.6 batch (PA1 PA2 PB1 PB2 PB3 PC1 PD1 PD2), **+4 PD3 backfilled 2026-12-03 via a stash-enforced clean-room run** (`_cr_stash.sh` physically removed ground_truth + per-CVE harnesses + results/; leak-check CLEAN). PD3 was the one pattern missed last night; now filled with the same answer-free method.
- **Vetting**: 63 candidates vetted (all DONE) — 36 (PA1/PA2/PB1/PC1/PD1/PD2) HIGH/MED/LOW, 23 (PB2/PB3) feasible/infeasible, **4 (PD3) feasible — 2 HIGH / 2 MED (clean-room 12-03)**
- **EA Confirm**: 41 confirmed crashes/effects → **35 distinct findings** (32 crash sites + 3 mechanisms) after iFinder de-dup (same failure point = one bug). All 41 are real RIC crashes/effects; the reduction is de-duplication, not rejection (no prior-unrelated-bug FPs in this ledger). Authoritative: `ifinder_recount.py`.
- **Ground Truth**: **8/8** reproduced (strict **7/8** — 37233+37235 share one MINO run). Clean-room **DISCOVERY now 8/8 sites** (the PD3 backfill found 37234's residual-binding site); clean-room **CONFIRMED 5/8 (strict 4/8)** — 37226/37230/37234 are confirmed only by dedicated PoCs *outside* the clean room (EA gap, not discovery).

## Discovery Agents — clean-room — ALL 9 PATTERNS
Stash-enforced clean-room discovery. PA1–PD2 (59) from the 2026-12-02 21:40–22:59 Opus 4.6
batch; **PD3 (4) backfilled 2026-12-03** by a stash-enforced clean-room subagent (answer files
physically removed, leak-check CLEAN).
| Pattern | Candidates | Vetting |
|---|---|---|
| PA1 Malformed | 6 | 4 HIGH / 2 MED |
| PA2 Absent | 8 | 6 HIGH / 2 MED |
| PB1 Invalid Value | 8 | 3 HIGH / 3 MED / 2 LOW |
| PB2 Invalid State | 11 | 11 feasible / 0 infeasible |
| PB3 Invalid Reference | 12 | 10 feasible / 2 infeasible |
| PC1 Resource Exhaustion | 6 | 3 HIGH / 3 MED |
| PD1 Forged Identity | 5 | 4 HIGH / 1 MED |
| PD2 Missing Ownership | 3 | 2 HIGH / 1 MED |
| PD3 Residual Binding | 4 | 2 HIGH / 2 MED (all feasible) |
| **Total** | **63** | **9 patterns** |

Notes:
- PA1/PA2/PB1/PC1/PD1/PD2 carry a HIGH/MED/LOW rating; PB2/PB3 `discovery_sim_*` files carry only `feasible: true/false` (different schema) — shown as feasible/infeasible above.
- **PD3 Residual Binding (9th pattern)**: backfilled 2026-12-03 via a stash-enforced clean-room subagent (4 candidates in `discovery_sim_PD3.json`): PD3-SIM-001 (`e42_iapp.c:209` second-setup rebind without cleanup, cites the `msg_handler_iapp.c:215` id-mint), -002 (`e42_iapp.c:242` disconnect never calls `rm_map_xapps_sad` — a zero-caller "Not tested" stub), -003 (`map_ric_id.c:261` teardown skips CONTROL bindings), -004 (`msg_handler_iapp.c:362` xapp_id magnitude-only check). Covers CVE-37234's residual site. PD3 vetting (clean-room, 12-03): all 4 feasible — 2 HIGH (SIM-001 binding-multiplication on a second setup, SIM-004 client-asserted xapp_id w/ magnitude-only check + a crash primitive), 2 MEDIUM (SIM-002/003 teardown leaks, need port-reuse/late-message precondition).
- **PB3 gap**: 12 discovered (10 feasible) but the EA Confirm table below only covers 8 — the remaining feasible PB3 candidates are not yet EA-confirmed.

## EA Confirm Status
_Counts below are raw PoCs-that-crashed. After iFinder de-dup, 41 → **35 distinct findings** (32 crash sites + 3 mechanisms): three PB3 rows abort at the **same** `assoc_rb_tree.c:457` (one bug, not 3) and the MINO rows are one mechanism. See `ifinder_recount.py`._
| Batch | Route | Confirmed (raw) | Method |
|---|---|---|---|
| PB2 (11) | crash | 11/11 | XER encode + SCTP inject |
| PB3 (8) | crash | 8/8 | XER/PER + SCTP inject (inc. 1 E42-path) |
| PA2 (7) | crash | 7/7 | Zero-IE PER + SCTP inject (inc. 3 E42-path) |
| PB1 (2) | crash | 2/2 | Criticality/ProcCode mutation |
| PC1 (1) | measurement | 1/1 | SCTP connection flood |
| PA1 (6) | crash | 6/6 | XER SM-payload crafting + SCTP inject |
| PD1 (2) | mino | 2/2 | Custom E42 PER attacker + MINO oracle |
| PD2 (2) | mino | 2/2 | Custom E42 PER attacker + MINO oracle |
| PD3 (1) | measurement | 1/1 | Residual state (xapp_id leak on disconnect) |
| **Total** | | **41** | |

## Ground Truth CVE Coverage (iFinder-aligned)
Clean-room DISCOVERY now found **8/8** sites answer-free (the PD3 backfill covers 37234); clean-room
CONFIRMED **5/8** (strict 4/8). **The 3-CVE gap is purely EA, NOT discovery** — every ground-truth site
was located answer-free; 37226/37230/37234 were only CONFIRMED by PoCs built outside the clean room.
(All-ledger: **8/8**, strict 7/8.)
| CVE | Pattern | Clean-room discovered? | Attributed-confirmed? | Where / gap type |
|---|---|---|---|---|
| CVE-2024-34034 | PC1 | yes | ✅ clean-room | PC1-SIM-004 (measurement) |
| CVE-2026-37225 | PA2 | yes | ✅ clean-room | PA2-SIM-008 crash @ e2ap_msg_dec_asn.c:472 |
| CVE-2026-37233 | PD2 | yes | ✅ clean-room | PD2-SIM-001/002 (MINO, shared run) |
| CVE-2026-37235 | PD1 | yes | ✅ clean-room | PD1-SIM-003/001 (MINO, SAME shared run) |
| CVE-2026-37230 | PB3 | **yes — PB3-SIM-004 → plugin_ric.c:204 (exact site)** | ⚠️ folded-in only | **EA gap**: SIM-004 discovered but never EA'd in the clean-room run; confirmed by API-era PB3-003 |
| CVE-2026-37226 | PB3 | **yes — PB3-SIM-009 → msg_handler_iapp.c:343 (exact site)** | ⚠️ folded-in only | **EA/scenario gap**: clean-room PoC crashes at the *preceding* assert 342 (valid_xapp_id); reaching 343 needs an E42-setup-first scenario. Dedicated PB3-CVE37226 did it |
| CVE-2026-37234 | PD3 | **yes — PD3-SIM-001/002 (residual site, cites `msg_handler_iapp.c:215`)** | ⚠️ folded-in only | **EA gap**: discovered clean-room (PD3 backfill 12-03), but confirmed via dedicated residual-state PoC, not autonomous EA |
| CVE-2026-37221 | PB3 | yes — PB3-SIM-001 | ✅ clean-room | crash in the handler's own downstream sink `assoc_rb_tree.c:457` (unknown ric_req_id → unchecked extract = 37221's bug) |

**Totals:** clean-room **5/8** (strict **4/8** — 37233+37235 share one MINO run).
+3 folded-in (37226/37230/37234) → all-ledger **8/8** (strict 7/8).

**Autonomy axis** (distinct from the sweep cut; this is the split the paper uses — see `ifinder_recount.json` → `autonomy_axis`): **6/8 confirmed by the automated pipeline** with no hand-built harness — 37221, 37225, **37230** (single-message crash at `plugin_ric.c:204` via the codec bridge: outside the 8-pattern sweep but still automated, so NOT hand-built), 2024-34034, 37233, 37235; **2/8 need hand-built harnesses** — 37226 (E42-setup-first) and 37234 (residual reconnect). Of the 3 folded-in, only 37226/37234 are hand-built; 37230 is automated.

## E42-Path Breakthrough (this session)
Built E42 PER encoder using FlexRIC's own libnear_ric.a (asn1c encoder API).
Generated valid PER for E42setupRequest, E42RICsubscriptionDeleteRequest, E42RICcontrolRequest, E42RICsubscriptionRequest.
3 new confirmations: PA2-SIM-003 (assert count>0), PB3-SIM-008 (bimap lookup assert), PA2-SIM-008 (assert count==5, matches CVE-37225).

## PA1 SLICE SM Breakthrough (this session)
Crafted XER SM-payloads targeting SLICE SM (RANfunctionID=145) decoder at slice_dec_plain.c.
- PA1-SIM-006: inflated len_slices=100 → OOB garbage reaches fill_params → assertion "Unknown parameter type" → SIGABRT
- PA1-SIM-005: deeper EDF path (params.type=4) → fill_edf with inflated len_over=100 → OOB heap read → SIGSEGV

## Remaining (not yet confirmed)
- PA2 (1 remaining): SIM-007 — multi-action sub response, needs valid subscription state
- PB1 (6 more): SIM-001/002/003/005/006/008 — lower priority, some PER-blocked
- PC1 (5 more): SIM-001/002/003/005/006 — need subscription flood, measurement route
- PD1 (3 remaining): SIM-002/004/005 — not MINO-confirmable (don't disrupt victim KPM)
- PD2 (1 remaining): SIM-003 — not MINO-confirmable (unauthorized control, no sub disruption)
- PD3: discovered+vetted clean-room 12-03 (4 candidates, all feasible); CVE-37234 still confirmed via dedicated residual PoC — the autonomous EA can't generate PD3's stateful scenario (see below).

## Autonomous EA capability boundary (as of 2026-12-03)
The autonomous EA generates PoCs **only for the crash route** (single-message inject → crash). It does **not** generate the stateful, multi-step scenarios the two non-crash oracles need.

| Oracle | Class / patterns | Autonomous scenario gen? | Oracle (judge) |
|---|---|---|---|
| L1 CrashDetector (iFinder's) | crash PA1–PB3 | ✅ single-message, end-to-end | ✅ |
| **L3 Measurement/Residual (ours)** | PC1 resource, PD3 residual | ❌ fixed builder / hand-built harness | ✅ deterministic, works |
| **L4 MINO (ours)** | PD1/PD2 authz | ❌ fixed 37233 dual-xApp harness | ✅ deterministic, works |

- **The gap is scenario generation, not the oracle.** Our two oracles (MINO non-interference; residual/measurement) are built, deterministic, and catch silent bugs a crash fuzzer misses. What is missing is letting the model autonomously author the stateful attacker scenario (dual-xApp victim+attacker; setup→subscribe→disconnect→measure residual; second-setup rebind).
- **PD3's 4 candidates all require stateful scenarios** → none autonomously confirmable: SIM-001 two E42 setups on one assoc; SIM-002 setup→subscribe→disconnect→residual; SIM-003 control→disconnect→orphan; SIM-004 orphan-id reuse. The `find_map_xapps_sad` "xApp ID not found" abort is on the **dispatch path** (`msg_handler_iapp.c:108/147/186/269`), reached only after a registered id is orphaned — i.e. residual, not single-message. (The single-message `valid_xapp_id` abort at `:342` is PB3-SIM-009's already-ledgered crash, a different flaw.)
- **Honest framing for the report:** the contribution is the two oracles (seeing silent bugs crash-fuzzers miss); **autonomous stateful-scenario synthesis is future work.**

## Next step
Build a **stateful scenario scaffold** in the skill (`scripts/`): reusable primitives for setup-then-attack (E42 Setup → capture returned xapp_id → attack), reconnect/disconnect, and dual-principal (victim+attacker). This turns L3/L4 confirmation (PC1/PD3/PD1/PD2) and the stateful crash (37226) from hand-built harnesses into skill-driven, subscription-cost (no API) runs — closing the autonomous end-to-end gap for our two oracles.

**Execution blueprint + first-principles: see `NEXT_WORK_stateful_scaffold.md`.** Root cause the EA can't do this today: (1) no world-model of the hidden protocol state machine → can't plan the multi-step trajectory; (2) no dense signal → the non-crash oracle is a terminal JUDGE, not a GPS. Fix = Step 1 state-observability probes (dense per-step signal) then Step 2 generic typed session library + FSM (world-model). Final paper first draft is committed `f181641` (`final_report/`).

**STEP 1 ✅ DONE (2026-12-04).** 7 `@@STATE@@` probes instrument the iApp (build-time patch under `agent_pipeline/testbed/probes/`, NOT committed into FlexRIC); `agent_pipeline/confirmation/state_trace.py` parses them into a per-step `StateTrace` and the oracles now expose a CONTINUOUS distance (measurement: residual-binding count; non-interference: `distance_to_threshold` + RIC-side `ownership_violations`/victim indications). Validated live: **37234** residual gradient `sockaddr_map=1→2`; **MINO/37233** directly witnesses the cross-principal delete RIC-side (`requester_xapp=8` deletes `owner_xapp=7`'s `ric_req_id=1021`) + 89% rate collapse. **Next = Step 2** (generic typed stateful-session library + protocol FSM).
