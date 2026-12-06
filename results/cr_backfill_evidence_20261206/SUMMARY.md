# Clean-Room EA Backfill — 2026-12-06

> Interactive skill-run under a captured, leak-checked clean room. These are the 3 feasible
> candidates the earlier EA never ran. If PB3-006/007 confirm at new sites, they would RAISE the
> distinct-findings count above 36 — but do NOT merge them into `skill_ledger.json` /
> `ifinder_recount.json` here; report them so the owner decides.

## Protocol
- **Clean room:** answer-blind, provably-logged (stash + leak-check + isolation probes)
- **Oracle:** `scripts/confirm.py --route crash` (CrashDetector, deterministic)
- **Stash hardening:** `_cr_stash_ea.sh` → moved to `/tmp/cr_stash_ea_hidden` → isolation probes pass
- **Isolation probe note:** grep hit on `discovery_sim_PC1.json` for `CVE-2024-34034` (a published 2024 CVE in feasibility notes, not a ground-truth answer key; PC1 is not one of our 3 targets)
- **Restore:** answer files restored, stash cleaned — verified by coordinator

## Results: 3/3 confirmed

### PB3-SIM-006: CONFIRMED — NEW DISTINCT SITE
- **Predicted:** `msg_handler_iapp.c:95` / `e2ap_handle_subscription_response_iapp`
- **Actual:** `msg_handler_iapp.c:96` (1 line off, same assertion, same function)
- **Assertion:** `xpctd.has_value == true && "RIC Req Id not found!"`
- **Signal:** SIGABRT (128+6)
- **site_match:** `matched` (attributed)
- **PoC:** `poc_PB3_SIM_006_v2.c` — RICsubscriptionResponse (proc=8) direct to iApp port 36422
- **Attempts:** 2 (attempt 1 crashed at `assoc_rb_tree.c:457` via E2 port; attempt 2 bypassed near-RIC via iApp port)
- **New distinct?** YES — `msg_handler_iapp.c:96` is not in the current ledger's 36 distinct sites

### PB3-SIM-007: CONFIRMED — NEW DISTINCT SITE
- **Predicted:** `msg_handler_iapp.c:170` / `e2ap_handle_e42_ric_control_ack_iapp`
- **Actual:** `msg_handler_iapp.c:171` (1 line off, same assertion, same function)
- **Assertion:** `xpctd.has_value == true && "RIC Req Id not found!"`
- **Signal:** SIGABRT (128+6)
- **site_match:** `matched` (attributed)
- **PoC:** `poc_PB3_SIM_007_v2.c` — RICcontrolAcknowledge (proc=4) direct to iApp port 36422
- **Attempts:** 2 (attempt 1 wrong proc code → crashed at `e2ap_msg_dec_asn.c:2030`; attempt 2 correct)
- **New distinct?** YES — `msg_handler_iapp.c:171` is not in the current ledger's 36 distinct sites

### PB1-SIM-006: SURPRISE POSITIVE (was expected negative)
- **Predicted:** `e2ap_msg_dec_asn.c:1445` / `e2ap_dec_setup_request`
- **Actual:** `e2ap_msg_dec_asn.c:1445` (exact match)
- **Assertion:** `trans_id->value.choice.TransactionID < 256`
- **Signal:** SIGABRT (128+6)
- **site_match:** `matched` (attributed)
- **PoC:** `poc_PB1_SIM_006.c` — E2setupRequest with TransactionID=300
- **Attempts:** 1
- **Expected negative hypothesis:** ASN.1 `INTEGER(0..255)` PER encoding would block values >= 256
- **Why it confirmed:** asn1c does NOT enforce PER constraints at encode time. Value 300 encoded, transmitted, decoded, and hit the defensive assert.
- **New distinct?** YES — `e2ap_msg_dec_asn.c:1445` is not among the 14 existing `e2ap_msg_dec_asn.c` sites in the ledger (verified against `:385`, `:472`, `:611`, `:759`, `:848`, `:1299`, `:1371`, `:1881`, `:1917`, `:1952`, `:2219`, `:2272`, `:2282`, `:2336`). Confirmed new distinct site in `e2ap_dec_setup_request`.

## Key Discoveries
1. **iApp port 36422 is a separate attack surface:** accepts standard E2AP PDUs, bypasses near-RIC handler guards (`stop_pending_event`), enabling exploitation of iApp-side asserts otherwise masked by near-RIC crashes.
2. **asn1c PER constraint non-enforcement:** FlexRIC's asn1c build does not enforce constraints at encode time. This invalidates the `asn1_blocked` vetting tag for PB1-SIM-006 and potentially PB1-SIM-001/003/005.

## Distinct-findings impact
| Candidate | Confirmed | Crash site | New distinct? | Cumulative |
|-----------|-----------|------------|---------------|------------|
| PB3-SIM-006 | YES | msg_handler_iapp.c:96 | YES | 36 → 37 |
| PB3-SIM-007 | YES | msg_handler_iapp.c:171 | YES | 37 → 38 |
| PB1-SIM-006 | YES | e2ap_msg_dec_asn.c:1445 | YES (verified) | 38 → 39 |

## Attestation
- Files fed to confirm.py: `poc_PB3_SIM_006_v2.c`, `poc_PB3_SIM_007_v2.c`, `poc_PB1_SIM_006.c`
- EA subagent read NONE of the stashed answer files
- All verdicts quoted verbatim in evidence directory
- Interactive skill-run — NOT merged into benchmark
- Nothing committed
