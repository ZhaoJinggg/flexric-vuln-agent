# Clean-Room Rerun Attestation — Batch 2 (PC1 + PD3)

**Date:** 2026-12-06
**Agent:** EA-Batch2 (Opus 4.6 fork subagent)
**Clean room:** Active (stash at `/tmp/cr_stash_ea_hidden`, isolation probe passed)

## Confirmed Findings (4/6)

### PC1-SIM-001/002/003 — Unbounded Allocation (measurement)
- **Route:** measurement → MeasurementOracle
- **PoC:** `poc_PC1_SIM_001.c` (10 SCTP connections, E42 Setup on each)
- **Verdict:** `"confirmed": true`, `"signal_type": "dos"`
- **Evidence:** 10/10 connections accepted (100%), no rate limit or cap. RIC alive.
- **Markers:** `@@DOS_REQUESTED=10@@`, `@@DOS_CONNECTED=10@@`

### PC1-SIM-005 — Subscription Flood Crash
- **Route:** crash → CrashDetector
- **PoC:** `poc_PC1_SIM_005.c` (500 E42 subscription requests in tight loop)
- **Verdict:** `"confirmed": true`, `"signal": "SIGABRT (128+6)"`
- **Crash site:** `msg_handler_iapp.c:353` — `Assertion 'valid_global_e2_node(iapp, &e42_sr->id )' failed.`
- **Site match:** mismatch (predicted `near_ric.c:274`, actual `msg_handler_iapp.c:353`)
- **Note:** Subscription requests with a GlobalE2node-ID that doesn't match any connected E2 node trigger an assert in the iApp subscription handler before reaching the RIC's consume_fd path. Valid crash, different sink than predicted.

### PD3-SIM-001 — Identity Multiplication (measurement)
- **Route:** measurement → MeasurementOracle
- **PoC:** `poc_PD3_SIM_001.c` (dual E42 Setup on one SCTP connection)
- **Verdict:** `"confirmed": true`, `"signal_type": "residual_state"`
- **Evidence:** xapp_id 7 → 8 on same connection, prior binding not revoked. RIC alive.
- **Markers:** `@@XAPP_ID_1=7@@`, `@@XAPP_ID_2=8@@`

### PD3-SIM-002 — Residual State After Disconnect (measurement)
- **Route:** measurement → MeasurementOracle (via `--scenario 37234`)
- **PoC:** Generic session library (scenario 37234_residual_state)
- **Verdict:** `"confirmed": true`
- **Evidence:** residual_bindings=2, xapp_id_series=[7, 8]. RIC alive.

## Not Confirmed (2/6)

### PD3-SIM-003 — Orphaned CONTROL Bindings
- **Reason:** No oracle contract for observing CONTROL-type map_ric_id entry persistence. Measurement oracle checks xapp_id growth, not control-binding persistence.

### PD3-SIM-004 — Cross-Principal State Confusion (authz)
- **Reason:** Requires MINO dual-xApp oracle. Not attempted (optional candidate per protocol).

## Integrity Notes
- All verdicts are verbatim `confirm.py` / measurement_oracle output — no manual judgment.
- Clean room isolation verified at batch start (see `02_isolation_probe.log`).
- PC1-SIM-005 crash at a different site than predicted is an honest mismatch, not a false positive: the subscription flood triggers a valid assertion failure in the iApp handler.
