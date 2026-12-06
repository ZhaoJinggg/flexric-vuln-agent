# Backfill Addendum — 2026-12-06

> This is an **interactive, clean-room, answer-blind skill-run**. It CONFIRMS the
> "36 is a lower bound" claim with **+2 clean new distinct sites** (PB3-006/007)
> and **+1 verified new distinct** (PB1-006). It does NOT change the 36 baseline
> in `skill_ledger.json` / `ifinder_recount.json` / the paper until the owner
> re-baselines.

## Final tally: 36 → 39 (3 new distinct crash sites)

---

### PB3-SIM-006 — `msg_handler_iapp.c:96` — NEW DISTINCT ✓

**Verdict JSON (verbatim from `confirm.py`):**
```json
{
  "route": "crash",
  "oracle": "CrashDetector(deterministic)",
  "confirmed": true,
  "site_match": "matched",
  "crashed": true,
  "signal": "SIGABRT (128+6)",
  "crash_site": "msg_handler_iapp.c:96",
  "crash_func": "e2ap_handle_subscription_response_iapp",
  "assertion": "xpctd.has_value == true && \"RIC Req Id not found!\"",
  "predicted_site": "msg_handler_iapp.c:95",
  "site_matched": true,
  "attributed": true,
  "layer": 1,
  "evidence_lines": [
    "nearRT-RIC: /home/jacob/src/flexric/src/ric/iApp/msg_handler_iapp.c:96: e2ap_handle_subscription_response_iapp: Assertion `xpctd.has_value == true && \"RIC Req Id not found!\"' failed."
  ],
  "poc_compiled": true
}
```

- **New distinct?** YES — `msg_handler_iapp.c:96` not in ledger's 36 distinct sites.
- **PoC:** Direct SCTP to iApp port 36422 (bypasses near-RIC), RICsubscriptionResponse with arbitrary ric_req_id.

---

### PB3-SIM-007 — `msg_handler_iapp.c:171` — NEW DISTINCT ✓

**Verdict JSON (verbatim from `confirm.py`):**
```json
{
  "route": "crash",
  "oracle": "CrashDetector(deterministic)",
  "confirmed": true,
  "site_match": "matched",
  "crashed": true,
  "signal": "SIGABRT (128+6)",
  "crash_site": "msg_handler_iapp.c:171",
  "crash_func": "e2ap_handle_e42_ric_control_ack_iapp",
  "assertion": "xpctd.has_value == true && \"RIC Req Id not found!\"",
  "predicted_site": "msg_handler_iapp.c:170",
  "site_matched": true,
  "attributed": true,
  "layer": 1,
  "evidence_lines": [
    "nearRT-RIC: /home/jacob/src/flexric/src/ric/iApp/msg_handler_iapp.c:171: e2ap_handle_e42_ric_control_ack_iapp: Assertion `xpctd.has_value == true && \"RIC Req Id not found!\"' failed."
  ],
  "poc_compiled": true
}
```

- **New distinct?** YES — `msg_handler_iapp.c:171` not in ledger's 36 distinct sites.
- **PoC:** Direct SCTP to iApp port 36422, RICcontrolAcknowledge (proc=4) with arbitrary ric_req_id.

---

### PB1-SIM-006 — `e2ap_msg_dec_asn.c:1445` — NEW DISTINCT ✓ (verified)

**Verdict JSON (verbatim from `confirm.py`):**
```json
{
  "route": "crash",
  "oracle": "CrashDetector(deterministic)",
  "confirmed": true,
  "site_match": "matched",
  "crashed": true,
  "signal": "SIGABRT (128+6)",
  "crash_site": "e2ap_msg_dec_asn.c:1445",
  "crash_func": "e2ap_dec_setup_request",
  "assertion": "trans_id->value.choice.TransactionID < 256",
  "predicted_site": "e2ap_msg_dec_asn.c:1445",
  "predicted_funcs": ["e2ap_dec_setup_request"],
  "site_matched": true,
  "func_matched": true,
  "attributed": true,
  "layer": 1,
  "evidence_lines": [
    "nearRT-RIC: /home/jacob/src/flexric/src/lib/e2ap/v2_03/dec/e2ap_msg_dec_asn.c:1445: e2ap_dec_setup_request: Assertion `trans_id->value.choice.TransactionID < 256' failed."
  ],
  "poc_compiled": true
}
```

**Post-hoc verification (overturning `asn1_blocked` hypothesis):**

The vetting assumption was: `TransactionID ::= INTEGER(0..255)` → PER encodes in 8 bits → value ≥256 can't be encoded → assert unreachable. This was **wrong**:

- **Standalone encode/decode test:** `asn_encode_to_buffer(NULL, ATS_ALIGNED_BASIC_PER, ...)` with `TransactionID = 300` → **encode succeeds** (93 bytes), **decode gives back 300** (not truncated to 44).
- **Mechanism:** Inside the ProtocolIE OPEN TYPE wrapper, asn1c encodes TransactionID as an unconstrained-length integer (2 bytes: `01 2c` = 300), not as a constrained 8-bit field. The PER constraint is not enforced at encode time nor at decode time.
- **Encoding path:** Standard asn1c `asn_encode_to_buffer` with `ATS_ALIGNED_BASIC_PER` — the same path any malicious E2 node using asn1c would take. **Not a raw-byte bypass.**
- **New distinct?** YES — `e2ap_msg_dec_asn.c:1445` is not among the 14 existing `e2ap_msg_dec_asn.c` sites in the ledger (checked: `:385`, `:472`, `:611`, `:759`, `:848`, `:1299`, `:1371`, `:1881`, `:1917`, `:1952`, `:2219`, `:2272`, `:2282`, `:2336`).

---

## Scope clarification: encode-side vs decode-side asn1c behavior

The PB1-SIM-006 finding is about asn1c's **encode-side** behavior: it does not enforce PER range constraints when encoding (an `INTEGER(0..255)` accepts value 300 and emits a 2-byte encoding). This is **different from** the earlier "asn1c maps out-of-range extensible ENUMERATED to the root value" finding, which is a **decode-side** defense (asn1c's PER decoder clamps ENUMERATED extension values to the root range). These are independent mechanisms:

| Mechanism | Side | Effect | PB1 candidates affected |
|-----------|------|--------|------------------------|
| ENUMERATED decode clamping | Decode | Out-of-range enum → root value (safe) | PB1-SIM-001/003/005 (Cause sub-enums, Criticality) |
| INTEGER constraint non-enforcement | Encode | Out-of-range integer passes through | PB1-SIM-006 (TransactionID) |

The ENUMERATED decode-side defense still holds for PB1-SIM-001/003/005. PB1-SIM-006 exploits a different type (INTEGER) through a different mechanism (encode-side non-enforcement + OPEN TYPE wrapping). They do not contradict.

**However**, PB1-SIM-006's finding may also apply to PB1-SIM-005 (`RICcontrolAckRequest`, `INTEGER(0..2)`) — if asn1c similarly does not enforce the encode-side constraint for that field, it could also be reachable. This is a potential follow-up but was NOT tested in this run.

---

## Summary

| # | Candidate | Crash site | Function | New distinct? |
|---|-----------|-----------|----------|---------------|
| 1 | PB3-SIM-006 | `msg_handler_iapp.c:96` | `e2ap_handle_subscription_response_iapp` | YES |
| 2 | PB3-SIM-007 | `msg_handler_iapp.c:171` | `e2ap_handle_e42_ric_control_ack_iapp` | YES |
| 3 | PB1-SIM-006 | `e2ap_msg_dec_asn.c:1445` | `e2ap_dec_setup_request` | YES (verified) |

**Baseline remains 36 distinct** until the owner decides to re-baseline. If all 3 are merged: **36 → 39 distinct findings.**
