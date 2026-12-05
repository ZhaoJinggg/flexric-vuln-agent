# MINO — Multi-tenant Non-interference state Oracle (design / feasibility note)

Date: 2026-11-21. Status: design before build. MINO is the project's own-contribution
pilot (RIC_Agent_Notes §10, Overview §9–10): the state-change observation method that
lets authorization-type flaws be *confirmed* where FlexRIC's logs cannot witness them.

## 1. The one rule
**Any operation by one xApp must not affect another xApp's observable results.** A
violation is a confirmed cross-principal flaw. This is a classic non-interference
property; the novelty claimed is only its application to the RIC, within this project's
literature set (InvaRAN already finds cross-app deletion — we do NOT claim uniqueness).

## 2. Target flaw
**CVE-2026-37233** — an identity-comparison error lets one xApp delete another xApp's
subscription. Task 3 left this UNCONFIRMED: FlexRIC's delete path logs only the
subscription identifier, not the initiator, so logs can't witness a cross-principal
effect. MINO confirms it by *observation* instead.

## 3. What the FlexRIC source confirms (grounding)
- **Victim is observable.** `examples/xApp/c/monitor/xapp_kpm_moni.c` subscribes via
  `report_sm_xapp_api(node, KPM_ran_function, &kpm_sub, sm_cb_kpm)`; the callback
  `sm_cb_kpm` fires on every `RIC_INDICATION`. Counting callback invocations over time
  IS the victim's observable stream.
- **Delete routes by RIC Request ID, not sender.** `src/ric/iApp/msg_handler_iapp.c`:
  the iApp keeps a `map_ric_id` (RIC-Req-ID ↔ xApp); the E42 subscription-delete handler
  (`e2ap_handle_e42_ric_subscription_delete_request_iapp`) and the delete-response path
  look up / `rm_map_ric_id` by the **RIC Request ID**. The ownership check that should
  tie the requesting xApp to the subscription is the 37233 defect.
- **Two crash vs non-crash regimes.** A delete for a **non-existent** Req-ID hits
  `find_ric_req_map_ric_id` → `assert(it != end && "Not found xApp RIC ID")` at
  `map_ric_id.c:227` — a CRASH (the 37235-class DoS we already confirm). A delete for a
  **valid victim** Req-ID from the wrong xApp does NOT crash — it silently removes the
  victim's subscription. **MINO targets this second, non-crash case.**
- **Attacker harness exists.** The committed `build_e42_xapp_poc()` already crafts a raw
  E42 subscription-delete over SCTP with a chosen `RICrequestID` / `XAPP_ID`; MINO reuses
  this, supplying the victim's *real* Req-ID instead of a fabricated one.

## 4. Testbed
`nearRT-RIC` + one `emu_agent_gnb` (E2 node, so KPM has data to report) + two E42
principals on localhost:
- **Victim xApp** — the KPM monitor, subscribed, `sm_cb_kpm` counted per second.
- **Attacker** — the raw-E42 harness; sends one cross-principal delete, nothing else.

## 5. Experiment & oracle (differential non-interference)
1. **Baseline (both benign):** victim subscribes; record its indication rate `r_v(t)`
   for a window. Attacker attaches but does nothing. Expect steady `r_v`.
2. **Attack:** attacker sends an E42 subscription-delete carrying the **victim's** RIC
   Request ID (and the attacker's own xApp ID). Continue recording `r_v(t)`.
3. **Witness:** the victim's indication stream drops to ~0 after the attack while the RIC
   stays alive. Interference observed.
4. **Differential control:** re-run identical except the attacker sends nothing (or
   deletes its *own* subscription). Victim stream stays steady. This attributes the drop
   to the cross-principal delete, not to noise.

**Confirmation criterion (honest):** a confirmed 37233 = victim indication rate collapses
after the attacker's op AND stays steady in the control, RIC alive throughout. The oracle
reads the **victim's real indication counter**, never a PoC's own stdout string (same
honesty bar as the LogJudge work).

## 6. Feasibility assessment
**Feasible, with one assumption to pin down during build:**
- ✅ Two xApps over E42 — the SDK supports multiple concurrent xApps.
- ✅ Victim stream observable — `sm_cb_kpm` invocation count.
- ✅ Attacker can craft the delete — existing raw-E42 PoC.
- ✅ Delete keyed on Req-ID with no sender check — the 37233 mechanism, confirmed in source.
- ⚠️ **Key unknown: how the attacker obtains the victim's RIC Request ID.** The ID is
  assigned xApp-side in the SDK; if the counter starts at a fixed value per xApp it is
  *predictable* (first subscription ⇒ well-known Req-ID), making the attack parameter-free.
  To confirm by reading the SDK's `report_sm_xapp_api` / `ric_req_id` assignment. Threat
  model (Overview §4) already allows an authenticated xApp that can learn/guess IDs, so
  even enumeration is in-scope; predictability just makes the PoC cleaner.
- ⚠️ **Precision matters:** the delete must carry the victim's *valid* Req-ID, or it hits
  the "not found" assert (crash, wrong regime). Build must read back the victim's assigned
  Req-ID (from its subscribe call / the iApp map) and reuse it exactly.
- ❌ **Out of first scope:** CVE-37234 (residual state) — not externally observable via
  non-interference; needs a white-box probe. Deferred.

## 7. Success / abandon criteria (from the notes)
- **Success:** the oracle flags the victim's subscription removed / stream broken by the
  attacker's op, with **zero false positives** on the all-benign baseline.
- **Abandon:** the victim's indication rate is too noisy to attribute the drop, or the
  RIC's external output is too coarse to reflect the deletion at all.

## 8. Build plan (incremental)
1. **B1 Observability:** stand up RIC + agent + victim KPM xApp; log `sm_cb_kpm` rate.
   Confirm a steady baseline (the non-interference control, no false positive). No attack.
2. **B2 ID capture:** determine/read the victim's RIC Request ID (SDK inspection).
3. **B3 Attack:** attacker sends the cross-principal delete with the victim's Req-ID;
   observe the stream collapse; run the differential control.
4. **B4 Oracle module:** wrap the victim-rate differential as a `NonInterferenceOracle`
   that returns a confirmed/again-with-evidence verdict — the state-change analogue of
   `LogJudge`, pluggable into the pipeline so non-crash candidates (37233, and later
   37235) become confirmable. This is the capability the refine-loop work set up.

## 9. Contribution framing (honest)
Reported as the project's own state-change observation method. It confirms a flaw
(37233) that crash-based testing and O-RAN fuzzers structurally miss — not because the
flaw is unknown (InvaRAN found cross-app deletion), but because *execution-level,
log-free confirmation on the FlexRIC RIC* is the stated literature gap (Overview §5).
Main experiments on v2.0.0; any new finding rechecked on v3.0.0 before external claims.
