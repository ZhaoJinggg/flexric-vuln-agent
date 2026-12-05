# EA Confirmation + Discovery Progress

**Started**: 2026-12-02 ~22:30
**Last Updated**: 2026-12-03 ~02:30
**Status**: 25 confirmed (24 crash + 1 measurement), 3 ground truth CVEs matched in this session

## Confirmed Findings Summary (25 entries in skill_ledger.json)

### By Pattern
| Pattern | Count | Route | Notes |
|---|---|---|---|
| PA2 (Absent Validation) | 4 | crash | Zero-IE decoders (SIGSEGV) |
| PB1 (Invalid Value) | 2 | crash | Criticality + procedureCode |
| PB2 (Invalid State) | 11 | crash | Unimplemented decoder asserts |
| PB3 (Invalid Reference) | 7 | crash | Unknown IDs + xapp_id validation |
| PC1 (Resource Exhaustion) | 1 | measurement | 50/50 connections, no cap |
| **Total** | **25** | | |

### Ground Truth CVE Coverage
| CVE | Pattern | Status | Evidence |
|---|---|---|---|
| CVE-2026-37221 | PB3 | MATCHED | PB3-SIM-001: unknown ric_req_id |
| CVE-2026-37230 | PB3 | MATCHED | PB3-003: unregistered ran_func_id |
| CVE-2024-34034 | PC1 | MATCHED | PC1-SIM-004: 50/50 conns, no cap |
| CVE-2026-37233 | PD2 | PRIOR | mino_result.json: 93% drop, RIC alive |
| CVE-2026-37225 | PA2 | PENDING | needs E42 sub with empty event trigger |
| CVE-2026-37226 | PB3 | PARTIAL | PB3-SIM-009 on xapp_id (precedes E2 node check) |
| CVE-2026-37234 | PD3 | PENDING | needs residual-state measurement |
| CVE-2026-37235 | PD1 | PENDING | needs MINO with custom SCTP attacker |

### Dedup Classes (7 unique root causes)
1. PA2-no-count-check: zero-IE NULL deref (4 confirmed)
2. PB1-criticality-mismatch: criticality!=reject assert (1+30 potential targets)
3. PB1-unhandled-procedurecode: cross-type decoder confusion
4. PB2-unimplemented-handler: assert(0!=0) on rare message types (11 confirmed)
5. PB3-unknown-reference: unknown IDs in lookup trees (5 confirmed)
6. PB3-xapp-id-validation: missing E42 setup -> valid_xapp_id assert (2 confirmed)
7. PC1-unbounded-connection: no connection cap on iApp SCTP (1 confirmed)

## MINO Status
- CVE-37233 confirmed in prior pipeline run (mino_result.json: 93% drop, RIC alive)
- Per-candidate MINO exec-wrapper approach failed (second KPM monitor triggers disconnect crash)
- Proper per-candidate MINO needs custom SCTP attacker with E42 PER encoding
- E42 observation baselines not yet captured

## Remaining Work
- PA2-SIM-003 (empty RAN funcs), PA2-SIM-008 (CVE-37225 empty event trigger)
- PD1/PD2 MINO: custom attacker with E42 encode (CVE-37235, CVE-37233 per-candidate)
- PD3 residual-state measurement (CVE-37234)
- CVE-37226 proper reproduction (E42 setup first, then non-existent E2 node)
