# Discovery + Vetting + EA Progress (Phase 2)

**Started**: 2026-12-02 ~23:30
**Last Updated**: 2026-12-03 (iFinder-aligned recount applied — counts below corrected; authoritative tally: `agent_pipeline/evaluation/ifinder_recount.py`)
**Clean Room**: RESTORED (_cr_restore.sh ran, sim outputs merged)

## Pipeline Summary
- **Discovery (clean-room batch, 2026-12-02 21:40–22:59)**: 59 candidates across **8 patterns** (PA1 PA2 PB1 PB2 PB3 PC1 PD1 PD2) — one coherent same-evening Opus 4.6 clean-room batch (verified by `discovery_sim_*.json` mtimes). **PD3 was NOT run in this batch.** The only PD3 discovery data (5 candidates) lives in the earlier, *separately-sourced* `discovery_union.json` (2026-12-02 20:07 — merged from an older first_run + 12-01 Haiku + 12-02 opus); it is a different batch and is kept OUT of the 59. CVE-37234 (PD3) was confirmed by a dedicated PoC
- **Vetting**: 59 candidates vetted (all DONE) — 36 (PA1/PA2/PB1/PC1/PD1/PD2) rated HIGH/MED/LOW, 23 (PB2/PB3) rated feasible/infeasible
- **EA Confirm**: 41 confirmed crashes/effects → **35 distinct findings** (32 crash sites + 3 mechanisms) after iFinder de-dup (same failure point = one bug). All 41 are real RIC crashes/effects; the reduction is de-duplication, not rejection (no prior-unrelated-bug FPs in this ledger). Authoritative: `ifinder_recount.py`.
- **Ground Truth**: **8/8** reproduced (strict **7/8** — 37233+37235 rest on one shared MINO run). **Clean-room-only (the answer-free 8-pattern sweep): 5/8 (strict 4/8)** — 37226/37230/37234 were reproduced by dedicated PoCs *outside* the clean room. (iFinder-aligned: a crash at the candidate's own downstream sink counts — e.g. 37221's PB3-SIM-001 aborts in the shared `assoc_rb_tree.c:457`, which IS its unchecked-lookup bug.)

## Discovery Agents — clean-room sim re-run (Opus 4.6) — ALL COMPLETE
This table is the **clean-room sim batch** (2026-12-02 21:40–22:59, 8 of 9 patterns),
verified against `discovery_sim_*.json` mtimes. PD3 is NOT in this batch — its 5 candidates
come only from the earlier, separately-sourced `discovery_union.json` (20:07) and are kept out of the 59.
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
| **Total** | **59** | **8 patterns** |

Notes:
- PA1/PA2/PB1/PC1/PD1/PD2 carry a HIGH/MED/LOW rating; PB2/PB3 `discovery_sim_*` files carry only `feasible: true/false` (different schema) — shown as feasible/infeasible above.
- **PD3 Residual Binding (9th pattern)**: NOT part of this clean-room batch. Its 5 candidates exist only in the earlier `discovery_union.json` (2026-12-02 20:07), itself merged from an older first_run + 12-01 Haiku + 12-02 opus — a different batch / model mix, deliberately kept separate from the 59. CVE-37234 was confirmed by a dedicated PoC (see Remaining, below).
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
Clean-room DISCOVERY found **7/8** sites answer-free (all but 37234); clean-room CONFIRMED
**5/8** (strict 4/8). **The 3-CVE gap is EA, NOT discovery** — the clean-room sweep located
37230's and 37226's exact sites, but they were confirmed only by PoCs built outside the
clean room. (All-ledger: **8/8**, strict 7/8.)
| CVE | Pattern | Clean-room discovered? | Attributed-confirmed? | Where / gap type |
|---|---|---|---|---|
| CVE-2024-34034 | PC1 | yes | ✅ clean-room | PC1-SIM-004 (measurement) |
| CVE-2026-37225 | PA2 | yes | ✅ clean-room | PA2-SIM-008 crash @ e2ap_msg_dec_asn.c:472 |
| CVE-2026-37233 | PD2 | yes | ✅ clean-room | PD2-SIM-001/002 (MINO, shared run) |
| CVE-2026-37235 | PD1 | yes | ✅ clean-room | PD1-SIM-003/001 (MINO, SAME shared run) |
| CVE-2026-37230 | PB3 | **yes — PB3-SIM-004 → plugin_ric.c:204 (exact site)** | ⚠️ folded-in only | **EA gap**: SIM-004 discovered but never EA'd in the clean-room run; confirmed by API-era PB3-003 |
| CVE-2026-37226 | PB3 | **yes — PB3-SIM-009 → msg_handler_iapp.c:343 (exact site)** | ⚠️ folded-in only | **EA/scenario gap**: clean-room PoC crashes at the *preceding* assert 342 (valid_xapp_id); reaching 343 needs an E42-setup-first scenario. Dedicated PB3-CVE37226 did it |
| CVE-2026-37234 | PD3 | **no — PD3 not in sweep** | ⚠️ folded-in only | **discovery gap**: PD3 excluded by design; dedicated PD3-CVE37234 (residual-state) |
| CVE-2026-37221 | PB3 | yes — PB3-SIM-001 | ✅ clean-room | crash in the handler's own downstream sink `assoc_rb_tree.c:457` (unknown ric_req_id → unchecked extract = 37221's bug) |

**Totals:** clean-room **5/8** (strict **4/8** — 37233+37235 share one MINO run).
+3 folded-in (37226/37230/37234) → all-ledger **8/8** (strict 7/8).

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
- PD3: CVE-37234 confirmed via dedicated PoC (not from sim discovery)
