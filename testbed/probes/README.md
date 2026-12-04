# iApp state-observability probes (Step 1 of the stateful scaffold)

**Why.** The agentic EA is a feedback-guided search. For crash bugs the crash
log is both judge *and* GPS: it announces the exact site, giving the refine loop
a directional gradient. For the *silent / stateful* classes (residual state,
cross-principal / non-interference) the RIC stays alive and emits nothing unless
the attack is staged *exactly*, so the oracle is a terminal binary judge with no
gradient. These probes turn the silent internal invariants into an observable
**per-step `@@STATE@@` trace** on the RIC's stdout, giving the loop a dense
"warmer / colder" signal.

**What it instruments** (`src/ric/iApp/`, FlexRIC v2.0.0):

| marker | site | silent invariant exposed |
|---|---|---|
| `@@STATE evt=setup_resp xapp_id=.. next_xapp_id=..@@` | `msg_handler_iapp.c:generate_setup_response` | monotonic xapp_id counter (never reclaimed) |
| `@@STATE evt=sock_reg xapp_id=.. sockaddr_map=..@@` | `e42_iapp.c` E42_SETUP_RESPONSE | xapp_id<->sockaddr binding count |
| `@@STATE evt=disconnect xapp_id=.. sockaddr_map=.. sub_map=..@@` | `e42_iapp.c` SCTP shutdown | residual binding: map does NOT shrink on disconnect |
| `@@STATE evt=sub_add owner_xapp=.. ric_req_id=.. sub_map=..@@` | `msg_handler_iapp.c` subscription req | subscription ownership record |
| `@@STATE evt=sub_del_req requester_xapp=.. target_ric_req=..@@` | `msg_handler_iapp.c` E42 sub-delete req | cross-principal delete (requester vs owner) |
| `@@STATE evt=sub_rm removed_owner_xapp=.. sub_map=..@@` | `map_ric_id.c:rm_map_ric_id` | subscription-map shrink + whose was removed |
| `@@STATE evt=ind_fwd to_xapp=.. ric_req_id=..@@` | `msg_handler_iapp.c` RIC indication | per-victim indication forwarding rate (RIC-side) |

All markers are `fflush`ed so they survive the RIC being killed at teardown.

**Apply / rebuild**

```bash
./apply_probes.sh [/path/to/flexric]   # default /home/jacob/src/flexric
```

Idempotent: re-running detects an already-applied patch and only rebuilds.
To remove: `git -C <flexric> apply --reverse iapp_state_probes.patch`.

**Consumed by.** `agent_pipeline/confirmation/state_trace.py` parses these markers
into a `StateTrace`; `measurement_oracle.py` and `noninterference_oracle.py` expose
a CONTINUOUS distance (residual-entry count, per-step ownership match, victim-rate
ratio) in addition to the binary verdict.
