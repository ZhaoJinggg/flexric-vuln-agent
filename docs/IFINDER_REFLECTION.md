# iFinder vs. Our Pipeline — Reflection on Why Our Results Are Weak

*Read-only comparison of `iFinder_upstream/src/ifinder/` against `agent_pipeline/`. Every claim cites file:line. Written 2026-12-01.*

---

## 1. Executive summary

- **Our Vetting agent is a near pass-through by construction.** Its system prompt adds a "Recall-Oriented Default" that tells the model to mark FEASIBLE whenever evidence is ambiguous, and to reject only with *clear positive evidence that the validation IS performed* (`agents/vetting.py:145-153`). On the E42 path, which has **no normative spec** to establish that positive evidence, this rule can essentially never fire — so 28/28 pass and there are zero false positives to measure precision against. iFinder's VA uses a **balanced** rule (`iFinder_upstream/src/ifinder/prompts.py:126`: prior handler validates → INFEASIBLE/drop; absent everywhere → FEASIBLE/keep) and actually drops candidates.
- **No schema enforcement anywhere in our pipeline.** Our DA/VA parse the model's **free-text JSON** with regex/brace-matching (`agents/discovery.py:65-75`, `agents/vetting.py:300`), and every parse failure **fails *open*** — all candidates default to feasible (`agents/vetting.py:318-325`). iFinder is **pydantic end-to-end**: DA reports by *calling* schema-enforced in-process MCP tools (`client.py:34-45`), and every artifact is `model_validate_json` (`pipeline.py:16,31,39,46`).
- **Our refinement is stateless.** `_revise_poc` starts a **fresh single-turn call every round** (`agents/exploitation.py:454-518`), so the model loses all prior reasoning between attempts. iFinder's EA runs inside a persistent **`MultiTurnSession`** that re-injects execute→analyze→refine into one conversation (`client.py:5,102-126`).
- **Our EA cannot compile/run inside its own session.** It returns C as text; an external orchestrator builds and runs it (`agents/exploitation.py:254-260` call `runner.execute_poc_full`). iFinder's EA holds its own build/run tools and iterates `go build` + re-run itself inside the loop (`prompts.py:305`). This is a *deliberate* safety-boundary adaptation on our side, but it costs us the tight self-correcting loop.
- **We confirm in one shot per candidate with no per-message coverage obligation.** iFinder builds a `coverage_map` of **message × IE** that the DA must cover (`pipeline.py:49-61,93`); our DA works from `config/patterns.yaml` with a looser catalog and no enforced IE-level audit space.
- **The "25/28" and "8/8" numbers are softer than they look.** 25/28 is *candidate-level* across 6 pattern classes, not 25 distinct bugs; honest de-dup by crash site collapses the crash classes to ~3 distinct sites. Only 3/8 CVEs are *fully automatic*; 5/8 still need hand-run harnesses. Exactly one finding outside the ground-truth set currently stands up (duplicate E2-node registration crash, `reg_e2_nodes.c:143`), unverified for novelty and undisclosed.

**Net:** our *discovery* recall is strong (8/8), but the two stages that create scientific value — **Vetting (precision) and automated Exploitation (reproduction)** — are the weak links, and both weaknesses are structural, not tuning.

---

## 2. Side-by-side architecture

| Stage | iFinder (file:line) | Ours (file:line) | Gap |
|---|---|---|---|
| Orchestration | `pipeline.py:64-130` DA→VA→EA, typed artifacts persisted & reloaded per stage | `main.py:` staged run, in-memory `Candidate` objects | iFinder can resume any stage from a validated artifact; ours re-runs in-process |
| Discovery output | DA **calls** schema-enforced report tools (in-process MCP, `client.py:34-45`); result is `DiscoveryResult` pydantic (`models.py:133`) | Free-text → `_first_candidate_array` regex/brace match (`discovery.py:65-75,276`) | No schema validation; brittle parsing |
| Coverage obligation | `build_coverage_map` message×IE audit space DA must cover (`pipeline.py:49-61`) | Catalog/pattern yaml, no enforced IE grid (`discovery.py:33-52`) | DA can silently under-cover |
| Vetting rule | **Balanced** drop/keep (`prompts.py:126`), enum `VettingVerdict` (`models.py:38-41`), `VettingStatistics{feasible,infeasible}` (`models.py:165-167`) | Same structure **+ Recall-Oriented Default** (`vetting.py:145-153`); free-text JSON (`vetting.py:300-313`) | Ours never rejects → 0 FP → precision uncomputable |
| Vetting parse failure | `model_validate_json` (hard fail if malformed) | **Fails open**: all → feasible (`vetting.py:318-325`) | Silent inflation of feasible set |
| EA tools | Own build/run tools, `go build` in-loop (`prompts.py:305`); least-privilege tool sets (`client.py:30`) | Returns C text; orchestrator compiles/runs (`exploitation.py:254-260`) | No in-session self-test (intentional, but costly) |
| EA refinement | Persistent `MultiTurnSession` (`client.py:102-126`) | Stateless `_revise_poc`, fresh turn/round (`exploitation.py:454-518`) | Loses context across attempts |
| EA testbed | `TestbedDriver` docker compose up/down, per-NF routing auto-derived (`pipeline.py:133-217`, `testbed.py`) | `TestbedRunner` bridges to WSL FlexRIC (`testbed/runner.py`) | Comparable; ours WSL-specific |
| Confirmation | EA verdict + trigger evidence; `confirmed:false` when ambiguous (`prompts.py:262`) | L1 crash / L2 LogJudge / L3 MeasurementOracle (`exploitation.py:278-325`); L4 MINO stands apart (`run_mino.py`) | Ours has **more** oracle layers (a genuine strength) but 2 aren't wired into the auto loop |

---

## 3. The four suspected gaps — confirmed

### 3.1 EA has no self-contained compile/run tools — **CONFIRMED (intentional adaptation, real cost)**
Our EA produces C and hands it to `runner.execute_poc_full` outside the model session (`exploitation.py:254-260`). iFinder's EA edits the PoC, runs `go build`, and re-runs *itself* inside its session (`prompts.py:305`), so the model sees its own build/runtime feedback immediately and in-context. We adopted external orchestration on purpose (safety boundary, C/ASN.1 complexity, honest-ledger integrity — the model must not self-grade). **Cost:** every build/run round-trip exits and re-enters the model cold, which compounds with 3.2.
**Fix:** keep orchestration external (right call for safety), but feed the *full* compile+run trace back into a *persistent* session (see 3.2) so the externality doesn't also mean amnesia.

### 3.2 Refinement is stateless — **CONFIRMED**
`_revise_poc` builds a new prompt and calls `_run_tool_loop` from scratch each round (`exploitation.py:454-518`); nothing carries the prior attempt's reasoning, only the raw last log tail is pasted in. iFinder keeps one `MultiTurnSession` and re-injects each round (`client.py:102-126`), so attempt *n* sees attempts *1..n-1*.
**Fix (M):** accumulate a messages list across refine rounds (or use the SDK's session object) so the model reasons over its own history. Memory note `refine-loop-implemented` already flagged this as ~30 min of work; it matters most on the hard, multi-step candidates (E2-path, state-change).

### 3.3 Discovery parsing is brittle, no schema — **CONFIRMED**
`_first_candidate_array` hunts for a JSON array by brace-balancing free text (`discovery.py:65-75`), and `_parse_candidates` (`discovery.py:276+`) tolerates field drift (`call_chain` vs `execution_path`). iFinder's DA **cannot** emit malformed output: it reports by calling schema-typed MCP tools (`client.py:34-45`) producing a validated `DiscoveryResult` (`models.py:133`).
**Fix (M):** switch DA (and VA) to tool-call / structured output, or at minimum validate against a pydantic model and **fail closed** instead of regex + fail-open.

### 3.4 Vetting filters nothing (28/28) — **CONFIRMED, root cause below**
See §4.

---

## 4. The Vetting 28/28 problem (deepest)

**Exact root cause — three compounding lines/blocks in `agents/vetting.py`:**

1. **Recall-Oriented Default (the primary cause), `vetting.py:145-153`:**
   > "When code evidence is ambiguous … mark the candidate as FEASIBLE … Only mark as INFEASIBLE when you have clear evidence that the validation IS performed somewhere in the procedure chain."
   This inverts the burden of proof. To reject, the model must *prove a negative is false* — find the validation actually being done. For **E42-path candidates there is no normative spec** (the prompt itself says so at `vetting.py:279-280`: "evaluate against secure coding practices only"), so "clear evidence the validation IS performed" is almost never attainable. Result: ambiguity → FEASIBLE, every time.

2. **Fail-open parse fallback, `vetting.py:318-325`:** if the JSON array can't be parsed, every candidate with `feasible is None` is set to `True` with rationale "could not be parsed; conservatively marking as feasible." So even a formatting hiccup inflates the feasible set.

3. **Free-text verdict, `vetting.py:300-313`:** `feasible = r.get("feasible", None)` reads an unvalidated field from regex-extracted JSON — no enum, no required field, no cross-check against `verdict`. Compare iFinder's typed `VettingVerdict` enum + `VettingStatistics{feasible, infeasible}` (`models.py:38-41,165-167`) that the pipeline logs as a real count (`pipeline.py:107`).

**Why precision is uncomputable:** precision = TP / (TP + FP). With 0 INFEASIBLE verdicts there are **no model-labeled negatives**, so there are no FP *candidates* to confront with ground truth — the denominator has only TPs by construction. The pipeline can report recall (did we keep the real ones? yes) but not precision (did we wrongly keep fake ones? unknown, because we kept *everything*). This is exactly why the Task-4 report lists precision as "remaining work."

**What a real filter requires (not just prompt-tuning):**
- Flip the default to **balanced** like iFinder (`prompts.py:126`): keep only if validation is *absent on the reachable path*, drop if a prior handler validates — symmetric, not recall-biased.
- Give the VA something it *can* reject on for E42 (no spec): e.g., reachability of the sink from attacker-controlled input, or a concrete upstream check in a prerequisite handler. Without a rejectable criterion, a balanced prompt alone still won't produce negatives.
- **Seed deliberate negatives** (known-safe/validated handlers) into the candidate set so the VA *can* score FP/TN, making precision measurable even before the live oracle.
- Pair with **crash-site matching** at the EA stage to separate true per-candidate confirmations from class-level collateral crashes — this is what collapses "25/28 candidates" to ~3 distinct crash sites and gives an honest precision denominator.

---

## 5. Other gaps found

- **No enforced coverage obligation.** iFinder makes DA cover a message×IE grid (`pipeline.py:49-61,93`); ours has a catalog but no "did you audit every IE" check, so DA recall is luck-of-the-prompt rather than guaranteed.
- **Two oracle layers are built but unwired in the auto loop.** `main.py:195` calls `exploit_candidate(c, runner, detector, judge)` — no `measurement_oracle` (L3) and no MINO (L4). The plumbing exists (`exploitation.py:311-325`) but is dormant, so DoS/34034 and state/37233 can't auto-confirm. (Cheapest single fix in the whole project.)
- **E2-path candidates don't auto-select the E2 skeleton.** `get_skeleton` (`poc_skeletons.py:620-630`) routes 4 patterns to the E42 skeleton and only the rest to `E2_SKELETON`; 37221/37230 therefore fall to hand harnesses even though `E2_SKELETON.send_e2_setup` (`poc_skeletons.py:274`) exists. The revise prompt already injects the E2-Setup-with-IE-id=50 requirement (`exploitation.py:470-487`), but the skeleton routing doesn't use it.
- **Model-per-stage / cost:** iFinder keeps least-privilege tool sets per agent (`client.py:30`); our EA model was hard-coded to Opus and later made configurable (`main.py:186`). Worth an explicit cheap-DA/strong-EA split.
- **Provenance** is tracked on our side (`llm_generated`/`template_fallback`, `exploitation.py:379`) — good; iFinder's is implicit.

---

## 6. Prioritized improvements

| # | Change | File | Effort | Expected effect | Course-realistic? |
|---|---|---|---|---|---|
| 1 | Wire `MeasurementOracle` into the auto loop + emit `@@` markers in DoS/residual templates | `main.py:195`, `testbed/poc_builder.py` | **S** | auto 3/8 → **5/8** (34034 + 37234) | Yes — now |
| 2 | Make Vetting **balanced**: drop the Recall-Oriented Default, add rejectable E42 criterion, seed known-safe negatives | `vetting.py:145-153` + candidate set | **M** | produces INFEASIBLE verdicts → **precision becomes computable**; enables ablation | Yes — highest scientific value |
| 3 | Run **crash-site matching** over the 28 candidates + emit ablation table (prompt-only / −VA / −EA / full) | new eval script + `results/` | **M** | honest precision; collapses 25/28 to distinct sites; fills the plan's primary comparison | Yes |
| 4 | **Stateful refinement**: accumulate messages across refine rounds | `exploitation.py:454-518` | **M** | better reproduction on hard candidates; fewer wasted attempts | Yes |
| 5 | Auto-route E2-path candidates to `E2_SKELETON` with IE id=50 handshake | `poc_skeletons.py:620`, discovery tagging | **M–L** | auto 5/8 → **7/8** (37221, 37230) | Stretch |
| 6 | **Schema-enforce DA/VA output** (tool-call or pydantic, fail-closed) | `discovery.py`, `vetting.py` | **M** | removes brittle parsing + fail-open inflation | Yes |
| 7 | MINO dual-xApp differential as an auto execution mode | loop + `run_mino.py` | **L** | auto 7/8 → **8/8** (37233) | Stretch / later |

**If you do only three:** #2 (makes precision real — the single biggest gap vs iFinder's headline result), #1 (cheap +2 on automation), #3 (fills the planned primary comparison). Together they turn "strong recall, no precision" into a defensible recall+precision story.

---

## 7. What we do better than iFinder (fair, not inflated)

- **More oracle layers for non-crash effects.** iFinder confirms by crash + log evidence; we add a MeasurementOracle (L3, DoS/resource) and MINO (L4, cross-principal non-interference) (`confirmation/measurement_oracle.py`, `confirmation/noninterference_oracle.py`). MINO genuinely confirms 37233 (18.43→0.69 ind/s), which the plan had filed as *likely unconfirmable from logs*. **Caveat:** 2 of these layers aren't wired into the auto loop yet (#1 above).
- **Honest-ledger discipline.** We never let a PoC's own "CONFIRMED" print count as evidence (`exploitation.py:272-276`, LogJudge quotes verbatim RIC log); de-dup by distinct crash site. This is stricter self-assessment hygiene than iFinder's.
- **Spec-enriched VA inputs** (procedure-dependency KB + WG11 excerpts, `vetting.py:195-267`) — good design; it's only undermined by the recall-biased *decision rule*, not the context.
- **Provenance tracking** of each PoC's origin (`exploitation.py:379`).

**Honesty reminder for any writeup:** 25/28 is candidate-level, not 25 bugs; only 1 finding outside the ground-truth set currently holds up, unverified for novelty and undisclosed. Don't call it a new CVE.
