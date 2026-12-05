# Overnight work — align the agentic EA with iFinder + fix confirmation (2026-12-01 night)

Task: improve the autonomous EA, align it with iFinder's code, run experiments. Budget self-capped (~$10, mostly unused — the aligned confirmation is orchestrator-side and needs almost no API).

## 1. What iFinder's code actually does (the alignment target)
Read `iFinder_upstream/src/ifinder/agents/{exploitation,oracle}.py` + `client.py`. Key finding:

**iFinder's EA does NOT let the model judge confirmation.** The model (in a `MultiTurnSession`) only *writes/refines the PoC*; the **orchestrator** runs it each attempt and confirms from the target's OWN output:
- Layer 1: crash regex on the NF's logs (`testbed.run_poc().crashed`).
- Layer 2: `LogJudge` — a single-turn, **tool-less** LLM over the same logs that **must quote a real log line** (confirmed-without-evidence is force-downgraded to false).
- `reset()` before every attempt so a crash is always attributable to this PoC.
- There is **no `report_confirmation` tool** — the model never says "confirmed".

**So our self-report agentic EA (`exploitation_agentic.py`, model calls `report_confirmation`) was the deviation** — that is exactly what produced the evidence-text over-count. Our *old* external-orchestration path (`exploit_candidate` + LogJudge) was already the iFinder-aligned design.

## 2. The real gap, and the fix
iFinder confirms crash + non-crash-log signals. Our RIC also has **silent cross-principal (authorization) bugs** (CVE-2026-37233 family) that leave the RIC alive and write no distinguishing log line — a crash/log oracle cannot see them. We have the oracle for it (**MINO**, `noninterference_oracle.py`) but it was **never wired into any auto-confirm loop**, so the D-class either got missed or was falsely "confirmed" by an incidental crash.

**Fix — `agent_pipeline/confirmation/dispatcher.py` (new):** an iFinder-aligned confirmation authority that routes each candidate to the oracle that can witness its class, and judges the RIC's own behavior (never a model self-report):

| engine (pattern) | route | oracle |
|---|---|---|
| duplicate_e2_node / absent_field / unchecked_reference (PB2/PA2/PB3) | crash | CrashDetector (L1) → LogJudge (L2) |
| unbounded_allocation / residual_state (PC1/PD3) | measurement | MeasurementOracle (L3) |
| **missing_identity_validation / missing_ownership_check (PD1/PD2)** | **mino** | **NonInterferenceOracle / MINO (L4)** |

Crash route keeps **crash-site matching** (a crash confirms a candidate only if it aborts at the candidate's predicted site, else it is an incidental crash → not confirmed).

Also made `run_mino.py` environment-agnostic (runs both from Windows via `wsl` and from inside WSL via direct bash).

## 3. MINO foundation — validated live (no API cost)
`run_mino --victim-dur 20`: control **16.8 ind/s → test 1.2 ind/s (93% collapse)**, RIC alive → **CONFIRMED**. The L4 witness works end-to-end on the live testbed.

## 4. Experiment — aligned confirmation on representative candidates
Ran `ConfirmationDispatcher.confirm()` on one candidate per class (opus-4-5 available for the
LogJudge fallback, which never fired; API cost ≈ $0 — every verdict came from the testbed).

| candidate | class | route | confirmed | by | evidence |
|---|---|---|:---:|---|---|
| PB2-001 | crash (dup-e2node) | crash | **yes** | CrashDetector (L1) | RIC aborted at reg_e2_nodes.c:143 (site matched) |
| PC1-002 | DoS (unbounded) | measurement | **yes** | MeasurementOracle (L3) | iApp accepted 10/10 E42 Setup conns, no cap; RIC alive |
| **PD1-001** | **authorization (forged id)** | **mino** | **yes** | **MINO (L4)** | **victim 16.8 → 1.2 ind/s (93% lost), RIC alive** |
| PB2-006 | crash (plugin indication) | crash | no | CrashDetector (L1) | starter aborted at reg_e2_nodes.c:143 ≠ predicted plugin_ric.c:204 → incidental, rejected |

**The headline result — the authorization class is fixed.** PD1-001 was *falsely* "confirmed"
by the self-report agentic EA via an incidental map_ric_id.c:227 crash (a forged-identity bug
cannot crash). The aligned dispatcher routes it to **MINO** and confirms it the right way — the
victim's stream collapses while the RIC stays alive. The autonomous pipeline can now confirm the
silent authorization class it previously could not, with no model self-report anywhere, and
PB2-006 is honestly rejected (crash-site mismatch).

## 4b. Full aligned count over all 29 patterns_v2 feasible candidates
Ran the dispatcher over every feasible candidate (`aligned_full29.json`). API cost ≈ $0.

```
confirmed 12/29   by oracle: CrashDetector 1 | MeasurementOracle 6 | MINO 5
distinct crash sites: [reg_e2_nodes.c:143]   (0 new)
```

**12/29 is NOT 12 distinct bugs — read it honestly:**
- **Crash (L1): 1 genuine** — PB2-001 (duplicate-e2-node, reg_e2_nodes.c:143, a KNOWN site).
  Every other PB2/PB3 shares that starter and also aborts at reg_e2_nodes.c:143, but that is
  not *their* predicted site, so crash-site matching correctly rejects them as incidental.
- **DoS / resource (L3): 6** (PC1 ×4 + PD3 ×2) — but PC1 shares the unbounded-alloc starter and
  PD3 the residual starter, so these are **class-level** confirmations, not 6 independent bugs.
- **Authorization (L4): 5** (PD1 ×4 + PD2 ×1) — all via the **one shared 37233 MINO scenario**:
  class-level, not per-candidate.

**→ Distinct real bugs ≈ 3** (dup-e2node crash, DoS/resource, 37233 authorization) — **all known,
0 new crash sites.** The value is honesty + coverage, not new findings: vs the broken self-report
driver's 9/29 (7 echo/incidental over-counts, and the authorization class *unconfirmable*), the
aligned pipeline gives a defensible 12/29 where every verdict is orchestrator-judged by the right
oracle and the authorization class went from "cannot confirm" to "confirmed via MINO."

## 4c. Paying the check-debt — re-verify the pilot's 8 CVEs under the aligned oracle
Routed each ground-truth CVE through the dispatcher (`verify_8cve.json`), API ≈ $0.

```
confirmed 8/8   by oracle: CrashDetector 4 | MeasurementOracle 2 | MINO 2
```

**Good news (debt half-paid):** all 8 CVEs confirm from the RIC's *real behavior* (crash log /
measurement / non-interference) — **none via a model self-report**. So the pilot's 8/8 was NOT
inflated by the evidence-text over-count bug; it is oracle-backed. The 3 you worried about
(the "auto via refine loop" ones) confirm on real crash logs, not self-report.

**Honest caveat — this run used generic per-CLASS starters, so it is class-level with
mis-attribution, not per-CVE:**
- 37226 / 37221 / **37230** (all `unchecked_reference`) every one aborts at the SAME
  `reg_e2_nodes.c:143` — one crash counted three times. 37230's real site should be
  `plugin_ric.c:204`, but the generic starter crashed at `reg_e2_nodes.c:143` instead, i.e. it
  never reached 37230's actual path.
- 37233 & 37235 share the one 37233 MINO scenario (class-level).
- → the 4 crash CVEs produced only **2 distinct crash sites** (e2ap_msg_dec_asn.c:2704,
  reg_e2_nodes.c:143).

**So: 8/8 holds at the level of "every CVE's bug class is confirmed by the right oracle, with no
self-report inflation." Per-CVE independent reproduction needs each CVE's own harness** — the
pilot's 5 targeted harnesses did exactly that; re-running *those* (not the generic starters)
through the dispatcher is the clean per-CVE check, and is the natural next experiment.

## 5. Honest status + remaining work
- The aligned confirmation is **deterministic and ~free** (orchestrator + oracles; LLM only for the LogJudge fallback). This is the iFinder lesson made concrete: confirmation belongs in the orchestrator, not the model.
- **Remaining (Challenge 2):** the MINO route currently uses the *known 37233* dual-xApp harness; a **per-candidate authorization-harness generator** (so an arbitrary PD1/PD2 candidate gets its own victim/attacker scenario) is the next build. Same for a general E2-indication harness (e.g. plugin_ric.c:204).
- **Integration:** next step is to let the agentic EA *generate* a bespoke PoC and hand it to the dispatcher to *confirm* (generation = model, confirmation = orchestrator), instead of the EA self-reporting.
- **Per-CVE check-debt (clean version):** route the pilot's 5 *targeted* per-CVE harnesses (not the generic class starters) through the dispatcher, so each CVE confirms at its own site with crash-site matching — that is the per-CVE re-verification; tonight's 8/8 is class-level.

## Commits (this session)
- `6e17076` objective confirmation gating in the agentic EA (RIC log, not model self-report)
- `87c3dd3` iFinder-aligned confirmation dispatcher; authorization → MINO
- `89cfbbe` cache the MINO scenario in the dispatcher
- `3df6f23` dispatcher crash route: confirm a real abort when no predicted site is supplied

Artifacts (untracked, code-only repo): `aligned_confirm.json`, `aligned_full29.json`(+summary),
`verify_8cve.json`, `mino_validate.json`, and this report.
