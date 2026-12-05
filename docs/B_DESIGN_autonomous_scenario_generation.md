# Component B — Autonomous Scenario Generation (Design)

*Design document. Architecture and staged plan only — no executable exploit code. For the SEC 521 Task-4 FlexRIC pilot.*
*Status: proposal, 2026-12-01.*

---

## 0. Purpose and scope

**Goal of B:** make confirmation *fully autonomous* — the agent generates the per-candidate scenario that reaches a bug's real site **itself**, so no human hand-writes a targeted harness.

**What B is NOT:**

- B is **not** Task A. A routes the *existing human-written* targeted harnesses through the dispatcher; the scenario is still human-authored, so A is **not** autonomy. A's role for B is a **yardstick** (§7): a generated scenario is "good" if it reaches the same site the human harness reached.
- B does **not** change the confirmation authority. Orchestrator-side confirmation (`confirmation/dispatcher.py`, crash→CrashDetector/LogJudge, resource→MeasurementOracle, authorization→MINO) is already built and stays the judge. B only replaces the *input* (the scenario) with a model-generated one.

**One-line framing (iFinder-aligned):** *model generates, orchestrator confirms.* iFinder's model edits a single PoC inside a fixed harness because its targets crash from one message. Our targets need a **multi-actor scenario**, so B's novelty is giving the generator the ability to build scenarios, not just edit one message — this is the part iFinder does not have.

---

## 1. Problem restatement

Three gaps separate today's class-level pipeline from full autonomy:

1. **Reach gap.** One generic starter per engine-class trips *a* signal, not the candidate's *own* site (e.g. CVE-37230's real site `plugin_ric.c:204` is never reached; the generic `unchecked_reference` starter aborts at `reg_e2_nodes.c:143`). The fixed harness cannot express the specific state needed.
2. **No-gradient gap (silent classes).** Authorization / state bugs leave the RIC alive and emit no distinguishing log line. A crash/log loop has nothing to climb toward, so it cannot iterate its way to the bug.
3. **Scenario gap.** Reaching a real site often needs several actors and an ordered sequence (victim + attacker xApp, a specific registration state, a disconnect/reconnect). Editing one PoC source cannot produce that.

B closes all three: a composable scenario space (gap 3), a reach predicate per class (gap 2), and a feedback loop that climbs the predicate to the real site (gap 1).

---

## 2. Design principles

- **Generation = model; confirmation = orchestrator.** Never let the model self-report a verdict (the over-count lesson). The model only proposes scenarios.
- **Bounded action space.** The model parameterizes a scenario template; it does not write arbitrary C from scratch. This keeps generation tractable, reviewable, and safer.
- **Honest by construction.** A generated scenario counts only when the *orchestrator* observes the target signal at the candidate's *predicted site* (crash-site matching) or meets the class predicate. Incidental crashes never count.
- **Deterministic, cheap confirmation.** The oracle path stays local and ~free; the model's budget is spent only on proposing/refining scenarios.

---

## 3. Architecture overview

```
Discovery/Vetting ──► Candidate ──► [B] Scenario Generator ──► ScenarioSpec
   (have it)                           │  propose
                                       ▼
                             Orchestrator runs on a FRESH RIC
                                       │  ObservedSignal (site / log / measurement / MINO)
                                       ▼
                             Reach predicate + site-matching  ──► reached? ──no──► refine (back to propose)
                                       │ yes
                                       ▼
                             ConfirmationDispatcher verdict  (built)
```

Only the **Scenario Generator** box and the **Reach predicate** are new. Discovery and the Dispatcher already exist.

---

## 4. B-primitives — the composable scenario space (closes gap 3)

A small, fixed library of building blocks the generator assembles into a `ScenarioSpec`. Each is a parameterized action against the local testbed — described here abstractly (the implementation lives behind the existing testbed runner, not in this doc):

| primitive          | parameters (abstract)                                                   |
| ------------------ | ----------------------------------------------------------------------- |
| start/connect xApp | role (victim/attacker), lifetime                                        |
| register E2 node   | func_id / RAN function, node identity                                   |
| send E2 message    | type (Setup / Subscription / Indication / Control), chosen field values |
| set identifier     | RIC request id, xApp id (incl. deliberately reused/forged values)       |
| lifecycle event    | disconnect, reconnect, abrupt-close                                     |
| observe            | query RIC liveness / indication stream / state                          |

`ScenarioSpec` (design-level shape, not code):

```
ScenarioSpec = {
  actors:   [ {role, lifetime} ... ],          # 1..N xApps
  setup:    [ primitive calls in order ],       # registration / identifiers
  trigger:  [ primitive calls in order ],       # the message/lifecycle sequence under test
  target:   { predicted_site | class_predicate } # what "reached" means for this candidate
}
```

The generator's job is to fill this structure for a given Candidate. Because the action space is bounded, "generation" is **parameter search over a template**, not free-form code synthesis.

---

## 5. Reach feedback — the gradient (closes gap 2, the hardest part)

The loop needs an intermediate signal so it can tell "getting closer" from "no". Two complementary sources:

1. **Coverage / instrumentation hook (site-level).** Build the RIC with lightweight instrumentation (e.g. per-function or per-basic-block reached flags, or an existing sanitizer's coverage). The predicate becomes: *did execution reach the function containing the predicted site?* This gives a gradient even when nothing crashes — the generator refines toward reaching the target function, then toward the exact fault condition.
2. **Per-class measurable predicate (effect-level).** When coverage is unavailable, use a class-specific measurable effect the generator can climb:
   - authorization → victim indication-rate drop (MINO signal),
   - resource → allocation / connection count vs a cap,
   - residual-state → an identifier that advances without cleanup.

The predicate is the loop's objective function. Without it, silent classes are un-iterable — this is the component that most determines whether B works.

---

## 6. Refine loop (iFinder-style, over scenarios)

```
budget = N attempts
spec = generator.propose(candidate)           # first guess from class + description
loop:
    signal = orchestrator.run(spec)           # fresh RIC each attempt
    if reached(signal, candidate.target):     # predicate §5 + site-match
        return dispatcher.confirm(spec)        # built, orchestrator-side
    spec = generator.refine(spec, signal)     # change a field / add an actor / reorder
    budget -= 1
```

- **Fresh RIC per attempt** (reset), so a signal is always attributable to this spec.
- **`generator.propose/refine`** is the only model call (iFinder's `MultiTurnSession` analog); everything else is deterministic.
- **Stopping:** reached, or budget exhausted → honest "not reproduced".

---

## 7. Per-candidate oracle harnesses (silent classes)

Today the MINO route uses the one hard-coded 37233 dual-xApp scenario. B parameterizes it:

- **Parameterized non-interference harness:** victim/attacker principals, shared resource, and timing taken from the *candidate*, not fixed. Any PD1/PD2 candidate gets its own victim/attacker pair.
- **General E2-indication harness:** able to aim an indication at an arbitrary func_id / state, so paths like `plugin_ric.c:204` are reachable instead of only the known crash sites.

These are the §4 primitives specialized for the two silent classes.

---

## 8. Honesty and evaluation

- **Site-matching (built) is the automatic grader.** A generated scenario confirms a candidate only if the observed signal lands at its predicted site / meets its predicate. The agent cannot pass by an incidental crash.
- **A is the regression yardstick.** For the 8 ground-truth CVEs we have human targeted harnesses (Task A). Grade B by: *does B's generated scenario reach the same site as the human harness?* Metric table:

| metric             | meaning                                                                 |
| ------------------ | ----------------------------------------------------------------------- |
| reach rate         | % candidates whose generated scenario hits the predicted site/predicate |
| distinct-site rate | # distinct real sites reached (vs today's ~2)                           |
| precision          | of "confirmed" verdicts, how many are at the true site (no incidental)  |
| autonomy           | reached **without** any human harness in the loop                       |

The headline claim B must earn: *"N of the 5 previously hand-built CVEs are now reproduced with zero human-written harness."*

---

## 9. Staged delivery

| stage  | deliverable                                                                                                           | success signal                                                             |
| ------ | --------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| **B0** | Parameterize the per-class template (fill-in-the-blanks `ScenarioSpec`); generator fills fields, no learning loop yet | some CVEs reach their own site by parameterization alone                   |
| **B1** | Add the reach predicate per class (coverage hook + effect predicate, §5)                                              | the loop has a non-trivial gradient on ≥1 silent class                     |
| **B2** | Close the refine loop (§6): model proposes/refines against the predicate, orchestrator-confirmed with site-matching   | ≥1 of the 5 hand-built CVEs reproduced with **no** human harness           |
| **B3** | Generalize to **unseen** candidates (not just the 8)                                                                  | a novel candidate reproduced end-to-end autonomously — the research payoff |

Each stage is independently demoable and measured against §8.

---

## 10. Interfaces into the existing code (abstract)

- Input: `Candidate` (as today, from `agents/base.py`), plus a `target` = predicted site(s) (`_predicted_sites`) or class predicate.
- New module (proposed): `agent_pipeline/generation/scenario_generator.py` — `propose(candidate) -> ScenarioSpec`, `refine(spec, signal) -> ScenarioSpec`.
- New module (proposed): `agent_pipeline/testbed/scenario_runner.py` — executes a `ScenarioSpec` via the existing `TestbedRunner` primitives, returns `ObservedSignal`.
- Reuse unchanged: `confirmation/dispatcher.py` as the final judge; `_crash_site_from_log` / site-matching as the grader; `run_mino` generalized per §7.

The generator feeds the dispatcher an explicit spec instead of `get_poc_for_candidate`'s generic starter — the same seam Task A needed.

### Realized (2026-12-06)

All of §10 is now built in `agent_pipeline/generation/`:
`scenario_spec.py` (bounded `ScenarioSpec` + `from_dict`), `scenario_runner.py`
(`LiveScenarioRunner`: spec → C via builders or in-spec `c_full_source`, fresh RIC,
`ObservedSignal`), `refine_loop.py` (`RefineLoop` + `CompositeReachPredicate` + the
`SignalJudge` seam), and `run_autonomous.py` (driver). Confirmation is reused unchanged
(`confirmation/dispatcher.py::judge_signal`).

Two generators satisfy the §6 "generation = model" seam, selected by `run_autonomous.py
--generator`:

- **`LLMScenarioGenerator`** (`--generator llm`, Anthropic API) — B's literal §6 generator;
  the path external reproducers use.
- **`FileScenarioGenerator`** (`--generator file`, **no API**) — the Claude Code /
  subscription path. A subagent authors the `ScenarioSpec` as JSON under
  `generation/specs/`; the generator replays it into the *same* loop with no model call.
  This keeps the subscription run B-conformant (bounded ScenarioSpec, model generates /
  orchestrator confirms) without pay-per-token credit — the project's standing constraint.

Both drive the identical runner → predicate → dispatcher path, so both are B-conformant;
only the proposer differs. This is the seam that replaces the ad-hoc `/tmp/poc.c` + direct
`confirm.py` EA calls (the §2 "bounded action space" requirement) with a logged,
re-runnable spec. Candidate source `--candidates sim` targets the current clean-room
`discovery_sim_*` set. First no-API end-to-end confirmations through this path:
PC1-SIM-001 and PD3-SIM-002 (2026-12-06).

---

## 11. Risks and constraints

- **Weak gradient.** If neither coverage nor an effect predicate is available for a class, that class stays un-iterable; §5 is the make-or-break component.
- **Testbed cost.** Fresh RIC per attempt × refine budget × candidates is slow; needs batching / parallel testbeds and a tight budget.
- **Over-fitting to the known 8.** Grading only on CVEs with human harnesses can reward memorization; B3 (unseen candidates) is the real test and must be held out.

---

## 12. Open decisions (need the user)

1. Coverage source for §5 — reuse an existing sanitizer/coverage build of FlexRIC, or add minimal instrumentation at the known sites only?
2. B scope for the course deliverable — stop at B2 (reproduce the known 5 autonomously) or attempt B3 (unseen candidate)?
3. Generator model — same Opus used elsewhere; what per-candidate attempt budget?
4. Do we build B's live generation + live run now, or design/dry-run the non-exploit parts (primitives, predicates, grader) first?
