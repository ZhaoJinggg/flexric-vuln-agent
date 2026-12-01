"""Dry-run of the Component B refine loop (design B §6) — wiring proof, not an exploit.

Runs the propose -> run -> reached? -> refine -> verdict loop end-to-end with the Mock
generator + Mock runner + stub reach predicate + stub confirmation authority on a single
sample Candidate. Touches NO live target, compiles nothing, sends nothing, and contains
no attack payload. Exercises both branches:

    * crash class  (PB3)  -> reached by crash-site matching after a refine,
    * silent class (PD1)  -> reached by the class effect predicate (MINO-style),
    * budget exhausted     -> honest "not reproduced".

Run directly:   python -m agent_pipeline.generation.tests.test_refine_loop_dryrun
Or the module:  python -m agent_pipeline.generation.refine_loop
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class _Candidate:
    """Minimal Candidate-shaped object (duck-typed) so the dry-run needs no model stack.
    The real loop takes ``agent_pipeline.agents.base.Candidate`` unchanged."""

    candidate_id: str
    pattern_id: str
    file_path: str = ""
    function_name: str = ""
    line_number: int | None = None
    description: str = ""
    entry_point: str = ""


def _run_one(label: str, candidate, reach_on_attempt: int, budget: int):
    from ..refine_loop import RefineLoop
    from ..scenario_runner import MockScenarioRunner

    print("\n" + "#" * 78)
    print(f"# CASE: {label}")
    print("#" * 78)
    loop = RefineLoop(
        runner=MockScenarioRunner(reach_on_attempt=reach_on_attempt),
        budget=budget,
        on_event=print,
    )
    result = loop.run(candidate)
    print("-" * 78)
    print(f"RESULT: reached={result.reached} status={result.status} "
          f"attempts={result.attempts} final_rev={result.final_spec.revision}")
    return result


def main() -> None:
    # Case 1: crash class — reached at predicted site after two misses + refines.
    crash_cand = _Candidate(
        candidate_id="DEMO-CRASH-001", pattern_id="PB3",
        file_path="src/ric/plugin_ric.c", function_name="handle_indication",
        line_number=204,
        description="unchecked reference reachable via plugin_ric.c:204")
    r1 = _run_one("crash class (PB3), reaches on attempt 3", crash_cand,
                  reach_on_attempt=3, budget=5)

    # Case 2: silent authorization class — reached by MINO-style effect predicate.
    authz_cand = _Candidate(
        candidate_id="DEMO-AUTHZ-001", pattern_id="PD1",
        file_path="src/ric/map_ric_id.c", function_name="lookup_ric_id",
        line_number=0,
        description="missing identity validation; victim indication rate collapses")
    r2 = _run_one("silent authz class (PD1), reaches on attempt 2", authz_cand,
                  reach_on_attempt=2, budget=5)

    # Case 3: budget exhausted — honest "not reproduced".
    stub_cand = _Candidate(
        candidate_id="DEMO-MISS-001", pattern_id="PB3",
        file_path="src/ric/plugin_ric.c", function_name="handle_indication",
        line_number=204, description="never reaches in the mock within budget")
    r3 = _run_one("budget exhausted (reach_on_attempt beyond budget)", stub_cand,
                  reach_on_attempt=99, budget=3)

    print("\n" + "=" * 78)
    print("DRY-RUN SUMMARY")
    print(f"  crash class : reached={r1.reached} (attempts={r1.attempts})")
    print(f"  authz class : reached={r2.reached} (attempts={r2.attempts})")
    print(f"  miss (budget): reached={r3.reached} status={r3.status}")
    print("=" * 78)

    # Fail-closed sanity checks (the wiring, not an exploit).
    assert r1.reached and r1.verdict is not None, "crash case should reach + get a verdict"
    assert r2.reached and r2.verdict is not None, "authz case should reach via effect predicate"
    assert (not r3.reached) and r3.status == "budget_exhausted", "miss case should be honest"
    print("OK: all wiring assertions passed.")


if __name__ == "__main__":
    main()
