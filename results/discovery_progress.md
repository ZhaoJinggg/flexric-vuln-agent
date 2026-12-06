# Discovery + Vetting + EA Progress (Phase 2)

**Started**: 2026-12-02 ~23:30
**Last Updated**: 2026-12-06 (EA backfill of 3 never-EA'd candidates + iFinder recount; then answer-blind-rerun corrections: PC1-SIM-005 site → `msg_handler_iapp.c:353`, PD3-SIM-003 downgraded; authoritative tally: `agent_pipeline/evaluation/ifinder_recount.py`)
**Clean Room**: RESTORED (_cr_restore_ea.sh ran, 10 new EA confirmations merged)

## Pipeline Summary
- **Discovery (clean-room)**: **63 candidates across all 9 patterns**. 59 from the 2026-12-02 21:40–22:59 Opus 4.6 batch (PA1 PA2 PB1 PB2 PB3 PC1 PD1 PD2), **+4 PD3 backfilled 2026-12-03 via a stash-enforced clean-room run** (`_cr_stash.sh` physically removed ground_truth + per-CVE harnesses + results/; leak-check CLEAN). PD3 was the one pattern missed last night; now filled with the same answer-free method.
- **Vetting**: 63 candidates vetted (all DONE) — 36 (PA1/PA2/PB1/PC1/PD1/PD2) HIGH/MED/LOW, 23 (PB2/PB3) feasible/infeasible, **4 (PD3) feasible — 2 HIGH / 2 MED (clean-room 12-03)**
- **EA Confirm**: 54 entries, 51 confirmed crashes/effects → **39 distinct findings** (36 crash sites + 3 mechanisms) after iFinder de-dup (same failure point = one bug). All 51 are real RIC crashes/effects; the reduction is de-duplication, not rejection (no prior-unrelated-bug FPs in this ledger). +10 from clean-room EA run (2026-12-05), +3 from EA backfill (2026-12-06: PB3-SIM-006, PB3-SIM-007, PB1-SIM-006), −1 from the answer-blind-rerun downgrade of PD3-SIM-003. The distinct total held at 39: PC1-SIM-005's site moved from `near_ric.c:274` to `msg_handler_iapp.c:353` (a new site) and the vacated `near_ric.c:274` was PD3-SIM-003's only trigger, so the swap nets zero. Authoritative: `ifinder_recount.py`.
- **Ground Truth**: **8/8** reproduced (strict **7/8** — 37233+37235 share one MINO run). Clean-room **DISCOVERY now 8/8 sites** (the PD3 backfill found 37234's residual-binding site); clean-room **CONFIRMED 5/8 (strict 4/8)** — 37226/37230/37234 are confirmed only by dedicated PoCs *outside* the clean room (EA gap, not discovery). The 3 backfill entries (12-06) are beyond-ground-truth; recall unchanged.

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
- **PB3 gap**: 12 discovered (10 feasible); EA Confirm table now covers 10 (8 original + 2 backfill SIM-006/007 on 12-06). All feasible PB3 candidates now EA-confirmed.

## EA Confirm Status
_Counts below are raw PoCs-that-crashed. After iFinder de-dup, 54 entries → 51 TP → **39 distinct findings** (36 crash sites + 3 mechanisms): multiple rows merge at the **same** crash site (e.g. `assoc_rb_tree.c:457` ←4, `e2ap_msg_dec_asn.c:472` ←2) and the MINO/measurement rows are mechanisms. See `ifinder_recount.py`._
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
| **CR-EA PB1** | crash | 2/5 | Clean-room EA (12-05): SIM-002 enum assert, SIM-008 msg-type whitelist; 3/5 asn1c-blocked |
| **CR-EA PC1** | crash+measurement | 4/5 | Clean-room EA (12-05): subscription flood ×3 measurement + 1 crash (msg_handler_iapp.c:353, corrected from near_ric.c:274); 1 OOM infeasible |
| **CR-EA PD3** | crash+measurement | 3/4 | Clean-room EA (12-05): identity multiply, residual state, control teardown; 1 MINO blocked by RIC crash |
| **CR-EA PA2** | crash | 1/1 | Clean-room EA (12-05): multi-action sub response (SIM-007 → assoc_rb_tree.c:457) |
| **Backfill PB3** | crash | 2/2 | EA backfill (12-06): SIM-006 → msg_handler_iapp.c:96, SIM-007 → :171 (iApp port 36422 bypass) |
| **Backfill PB1** | crash | 1/1 | EA backfill (12-06): SIM-006 → e2ap_msg_dec_asn.c:1445 (asn1c encode-side INTEGER non-enforcement) |
| **Total** | | **54** | |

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

## Clean-room EA Run (2026-12-05)
Stash-enforced clean-room (`_cr_stash_ea.sh` removes ground_truth.yaml, per-CVE harnesses, CVE-revealing results; leak-check CLEAN). Three sequential Opus 4.6 subagents (testbed exclusivity: SCTP port conflict prevents parallelism). Results in `ea_cr_pb1_results.json`, `ea_cr_pc1_pd3_results.json`, `ea_cr_pa2_results.json`.

**+10 confirmed** (2 PB1 + 4 PC1 + 3 PD3 + 1 PA2):
- **PB1-SIM-002**: crash @ `e2ap_msg_dec_asn.c:685` — cause.ricRequest=11 exceeds stricter `< 11` check in subscription response decoder (3 attempts: wrong criticality → wrong ProtocolIE_ID → confirmed)
- **PB1-SIM-008**: crash @ `msg_handler_ric.c:93` — E2setupFailure msg_type=13 not in check_valid_msg_type whitelist (1 attempt)
- **PC1-SIM-001/002/003**: measurement confirmed — 50/50 subscription flood, timer fd leak (timerfd_create in fwd_ric_subscription_request), no cleanup. Same PoC, 3 distinct unbounded-growth vectors
- **PC1-SIM-005**: crash @ `msg_handler_iapp.c:353` `e2ap_handle_e42_ric_subscription_request_iapp` (`valid_global_e2_node`) — subscription flood. Site corrected from `near_ric.c:274` (the 12-05 pre-encoded-PDU run aborted downstream in `consume_fd`; the answer-blind rerun with properly ASN.1-encoded subscriptions aborts at the true failure point). Still a real crash (iFinder Layer 1).
- **PD3-SIM-001**: measurement — dual E42 Setup on same connection → identity multiplication (xapp_id 7→8, prior bindings not revoked)
- **PD3-SIM-002**: measurement — SCENARIO_37234 disconnect residual (generic session library), @@CONFIRMED marker
- **PD3-SIM-003**: ~~crash @ `near_ric.c:274` consume_fd~~ **DOWNGRADED (not confirmed)** — the answer-blind rerun did not reproduce it as a distinct finding: its only trigger was the shared `near_ric.c:274` `consume_fd` sink, and the residual CONTROL-binding teardown gap at `map_ric_id.c:261` has no deterministic crash path and no measurement-oracle contract. Real code defect, but not a separately-confirmed vulnerability.
- **PA2-SIM-007**: crash @ `assoc_rb_tree.c:457` — rogue E2 node sends RIC Subscription Response with 2 admitted actions

**Not confirmed (5):**
- **PB1-SIM-001/003/005**: asn1c `NativeEnumerated_decode_aper` defense — extension enum values beyond map_count always mapped to first root value (0). Dead code from exploitation perspective.
- **PC1-SIM-006**: OOM requires exhausting system memory (exceeds testbed timeout)
- **PD3-SIM-004**: authorization bypass proven by state trace (sub_add owner_xapp=7 from attacker), but RIC crashes from consume_fd bug before MINO oracle can measure

**Key finding**: asn1c 0.9.29 provides implicit defense-in-depth for extensible ENUMERATED types with no defined extension additions — the PER decoder's `NativeEnumerated_decode_aper` extension workaround maps all out-of-range extension values to first root enum, making FlexRIC's range asserts unreachable. This blocks 3/5 PB1 candidates and applies to all copy_cause sub-enum asserts.

## Remaining (not yet confirmed)
- PB1 (3 remaining): SIM-001/003/005 — **asn1c NativeEnumerated_decode_aper defense blocks exploitation** (extensible ENUMERATED with no defined extensions → decoder always maps to root range); SIM-006 now CONFIRMED (backfill 12-06)
- PC1 (1 remaining): SIM-006 — OOM crash requires exhausting system memory, exceeds testbed 30s timeout; unbounded growth proven by SIM-001/002/003 measurement
- PD1 (3 remaining): SIM-002/004/005 — not MINO-confirmable (don't disrupt victim KPM)
- PD2 (1 remaining): SIM-003 — not MINO-confirmable (unauthorized control, no sub disruption)
- PD3 (1 remaining): SIM-004 — MINO oracle requires RIC_ALIVE=true but RIC crashes from consume_fd bug (near_ric.c:274) during injection; state trace proves authorization bypass (sub_add owner_xapp=7 from attacker connection) but oracle cannot confirm

## Autonomous EA capability boundary (as of 2026-12-05, post clean-room EA)
The autonomous EA now generates PoCs for **crash AND measurement routes** (single/multi-message inject → crash or measurement marker). The clean-room EA (2026-12-05) confirmed PC1/PD3 measurement candidates autonomously using the generic session library. It does **not** generate the full stateful MINO scenarios (dual-xApp victim+attacker).

| Oracle | Class / patterns | Autonomous scenario gen? | Oracle (judge) |
|---|---|---|---|
| L1 CrashDetector (iFinder's) | crash PA1–PB3 | ✅ single-message, end-to-end | ✅ |
| **L3 Measurement/Residual (ours)** | PC1 resource, PD3 residual | ✅ clean-room EA (2026-12-05): 7/9 confirmed | ✅ deterministic, works |
| **L4 MINO (ours)** | PD1/PD2 authz | ❌ fixed 37233 dual-xApp harness | ✅ deterministic, works |

- **The gap is scenario generation, not the oracle.** Our two oracles (MINO non-interference; residual/measurement) are built, deterministic, and catch silent bugs a crash fuzzer misses. What is missing is letting the model autonomously author the stateful attacker scenario (dual-xApp victim+attacker; setup→subscribe→disconnect→measure residual; second-setup rebind).
- **PD3 update (2026-12-05)**: 3/4 now confirmed by clean-room EA (SIM-001 identity multiply, SIM-002 residual via generic session library, SIM-003 crash). Only SIM-004 (MINO) remains unconfirmed. Original assessment below no longer fully applies.
- **PD3's 4 candidates all require stateful scenarios** → ~~none autonomously confirmable~~ 3/4 confirmed by clean-room EA: SIM-001 two E42 setups on one assoc; SIM-002 setup→subscribe→disconnect→residual; SIM-003 control→disconnect→orphan; SIM-004 orphan-id reuse. The `find_map_xapps_sad` "xApp ID not found" abort is on the **dispatch path** (`msg_handler_iapp.c:108/147/186/269`), reached only after a registered id is orphaned — i.e. residual, not single-message. (The single-message `valid_xapp_id` abort at `:342` is PB3-SIM-009's already-ledgered crash, a different flaw.)
- **Honest framing for the report:** the contribution is the two oracles (seeing silent bugs crash-fuzzers miss); **autonomous stateful-scenario synthesis is future work.**

## Next step
Build a **stateful scenario scaffold** in the skill (`scripts/`): reusable primitives for setup-then-attack (E42 Setup → capture returned xapp_id → attack), reconnect/disconnect, and dual-principal (victim+attacker). This turns L3/L4 confirmation (PC1/PD3/PD1/PD2) and the stateful crash (37226) from hand-built harnesses into skill-driven, subscription-cost (no API) runs — closing the autonomous end-to-end gap for our two oracles.

**Execution blueprint + first-principles: see `NEXT_WORK_stateful_scaffold.md`.** Root cause the EA can't do this today: (1) no world-model of the hidden protocol state machine → can't plan the multi-step trajectory; (2) no dense signal → the non-crash oracle is a terminal JUDGE, not a GPS. Fix = Step 1 state-observability probes (dense per-step signal) then Step 2 generic typed session library + FSM (world-model). Final paper first draft is committed `f181641` (`final_report/`).

**STEP 1 ✅ DONE (2026-12-04).** 7 `@@STATE@@` probes instrument the iApp (build-time patch under `agent_pipeline/testbed/probes/`, NOT committed into FlexRIC); `agent_pipeline/confirmation/state_trace.py` parses them into a per-step `StateTrace` and the oracles now expose a CONTINUOUS distance (measurement: residual-binding count; non-interference: `distance_to_threshold` + RIC-side `ownership_violations`/victim indications). Validated live: **37234** residual gradient `sockaddr_map=1→2`; **MINO/37233** directly witnesses the cross-principal delete RIC-side (`requester_xapp=8` deletes `owner_xapp=7`'s `ric_req_id=1021`) + 89% rate collapse. **Next = Step 2** (generic typed stateful-session library + protocol FSM).

## Git commit log (session progress)
```
46ef09e docs(paper): remove API-credit-availability caveat from limitations
1deadc4 docs: mark Step 3 done in scaffold blueprint
8debac1 feat(stateful): Step 3 — delete primitive, MINO scenario, EA integration + paper update
0f3ea4f feat(stateful): Step 2 — generic session library + E42 protocol FSM
a8208ac feat(stateful): Step 1 — state-observability probes + continuous-distance oracles
45b3790 docs: next-work blueprint — stateful-scenario scaffold (state probes + session library)
f181641 docs(paper): restore original title + MINO expansion
77e9184 docs(paper): final report first draft (3-agent reviewed + revised)
28c3551 docs: autonomous EA capability boundary + next step
693f4d0 feat(vetting): PD3 clean-room vetting — all 4 feasible (2 HIGH / 2 MED)
8ac8c2c feat(discovery): backfill PD3 (Residual Binding) via stash-enforced clean room
ab16993 feat(eval): iFinder-aligned recount (attribution + dedup + recall)
9424a3b fix(exploitation): function-level crash attribution — kill LogJudge over-count
8165cd8 feat(skill): flexric-vuln-agent — agentic stages in Claude Code, deterministic confirm
```

## EA Backfill (2026-12-06)
Interactive, clean-room, answer-blind EA of 3 candidates never EA'd during the original sweep.
Evidence in `cr_backfill_evidence_20261206/`. All 3 confirmed at new distinct crash sites.

| Candidate | Crash site | Function | New distinct? |
|---|---|---|---|
| PB3-SIM-006 | `msg_handler_iapp.c:96` | `e2ap_handle_subscription_response_iapp` | YES |
| PB3-SIM-007 | `msg_handler_iapp.c:171` | `e2ap_handle_e42_ric_control_ack_iapp` | YES |
| PB1-SIM-006 | `e2ap_msg_dec_asn.c:1445` | `e2ap_dec_setup_request` | YES (verified) |

**Key findings:**
- **iApp port 36422 bypass** (PB3-006/007): Direct SCTP to iApp port avoids near-RIC's `stop_pending_event` crash, enabling exploitation of iApp-side asserts.
- **asn1c encode-side INTEGER non-enforcement** (PB1-006): `INTEGER(0..255)` accepts value 300 at encode time (2-byte OPEN TYPE encoding, not truncated to 8 bits). This is a DIFFERENT mechanism from the decode-side ENUMERATED clamping that blocks PB1-SIM-001/003/005. Standard asn1c `asn_encode_to_buffer` path, not a raw-byte bypass.

**2026-12-05 (uncommitted):**
- Created `_cr_stash_ea.sh` / `_cr_restore_ea.sh` for EA-phase clean-room stash
- Ran 3 sequential Opus 4.6 EA subagents in stash-enforced clean room (PB1, PC1+PD3, PA2)
- +10 confirmed entries merged into `skill_ledger.json` (41→51)
- iFinder recount: 36 distinct findings (was 35), clean-room 34 distinct (was 32)
- Updated `discovery_progress.md`, `SKILL.md`, `main.tex` with new counts
- Key finding: asn1c defense-in-depth blocks extensible ENUMERATED exploitation (3/5 PB1 candidates)

**2026-12-06 (uncommitted):**
- EA backfill of 3 never-EA'd candidates (PB3-SIM-006, PB3-SIM-007, PB1-SIM-006)
- All 3 confirmed at new distinct crash sites → +3 merged into `skill_ledger.json` (51→54)
- iFinder recount: 39 distinct findings (36 crash + 3 mech), clean-room 37 (34 crash + 3 mech)
- Recall unchanged: 8/8 (strict 7/8)
- Key findings: iApp port 36422 bypass; asn1c encode-side INTEGER non-enforcement
- Evidence: `cr_backfill_evidence_20261206/BACKFILL_ADDENDUM.md`

**2026-12-06 — answer-blind-rerun corrections (uncommitted):**
- PC1-SIM-005 crash site corrected `near_ric.c:274` → `msg_handler_iapp.c:353` (`valid_global_e2_node`): the ASN.1-encoded rerun lands on the true subscription-flood failure point, not the pre-encoded run's downstream `consume_fd` abort.
- PD3-SIM-003 downgraded to NOT confirmed: not reproducible answer-blind as a distinct finding (only trigger was the shared `near_ric.c:274` `consume_fd` sink; CONTROL-teardown gap has no crash path / no measurement contract).
- iFinder recount: confirmed 52 → **51**; distinct findings **held at 39** (36 crash + 3 mech) — the site swap nets zero (`near_ric.c:274` vacated, `msg_handler_iapp.c:353` added). Recall unchanged **8/8**; autonomy axis unchanged **6/8**. Both candidates are `ground_truth_cve: null`.
- Evidence: `cr_rerun_evidence_20261206/COMPARISON.md`
