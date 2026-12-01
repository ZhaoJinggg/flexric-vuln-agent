"""Integration: the Component B refine loop driving the REAL ConfirmationDispatcher
JUDGMENT on provided signals — wiring proof, not an exploit.

Runs the propose -> run -> reached? -> refine -> verdict loop with the Mock generator +
Mock runner (canned, offline signals) + the REAL ``ConfirmationDispatcher.judge_signal``
as the confirmation authority. This proves the plumbing agreed in design B: generation
stays mock (no payload), running stays mock (no live target), and ONLY the judgment half
becomes real. Touches NO testbed and NO network:

  * ``confirm()`` / ``_run_starter`` (the parts that would build + run a RIC) are
    booby-trapped to raise, so any accidental live run fails the test loudly;
  * the real judgment used is ``judge_signal``, which applies the dispatcher's existing
    oracle logic (crash-site matching / MINO interpretation) to an ALREADY-observed signal.

Covered:
  * crash class  (PB3) -> reached by crash-site matching -> real CrashDetector verdict,
  * crash-site matching rule: reached site == predicted -> confirmed; mismatch -> not,
  * authz class  (PD1) -> reached by the class effect predicate -> real MINO verdict,
  * authz not-confirmed when the victim indication rate holds (no non-interference break).

Run directly:   python -m agent_pipeline.generation.tests.test_real_authority_integration
"""

from __future__ import annotations

from ...agents.base import Candidate
from ...confirmation.dispatcher import ConfirmationDispatcher, ConfirmationVerdict
from ..refine_loop import RefineLoop
from ..scenario_generator import MockScenarioGenerator
from ..scenario_runner import MockScenarioRunner, ObservedSignal


def _judge_only_dispatcher() -> ConfirmationDispatcher:
    """A real ``ConfirmationDispatcher`` whose testbed entry point is booby-trapped: if the
    loop ever tried to RUN the scenario (``confirm`` -> ``_run_starter``), the test fails
    loudly. ``judge_signal`` must reach a verdict without it."""
    disp = ConfirmationDispatcher()

    def _boom(*_a, **_k):  # pragma: no cover - only fires on a wiring regression
        raise AssertionError("judge_signal must NOT run the testbed (_run_starter called)")

    disp._run_starter = _boom  # type: ignore[assignment]
    return disp


def _crash_candidate() -> Candidate:
    return Candidate(
        candidate_id="IT-CRASH-001", pattern_id="PB3", entry_point="e2ap",
        file_path="src/ric/plugin_ric.c", function_name="handle_indication",
        line_number=204,
        description="unchecked reference reachable via plugin_ric.c:204")


def _authz_candidate() -> Candidate:
    return Candidate(
        candidate_id="IT-AUTHZ-001", pattern_id="PD1", entry_point="e2ap",
        file_path="src/ric/map_ric_id.c", function_name="lookup_ric_id",
        line_number=0,
        description="missing identity validation; victim indication rate collapses")


def test_crash_class_loop_confirms_via_real_judgment() -> None:
    """crash class: loop reaches the predicted site, the REAL dispatcher judges the signal
    and returns a confirmed ConfirmationVerdict from the crash oracle."""
    cand = _crash_candidate()
    loop = RefineLoop(
        generator=MockScenarioGenerator(),
        runner=MockScenarioRunner(reach_on_attempt=1),  # canned reach at the predicted site
        authority=_judge_only_dispatcher(),
        budget=3,
    )
    res = loop.run(cand)
    assert res.reached, "crash candidate should reach the predicted site in the mock"
    assert isinstance(res.verdict, ConfirmationVerdict), "real judgment must return a ConfirmationVerdict"
    assert res.verdict.confirmed is True, "matching crash site should confirm"
    assert res.verdict.oracle == "CrashDetector", f"expected crash oracle, got {res.verdict.oracle}"
    assert res.verdict.site_matched is True


def test_crash_site_mismatch_not_confirmed() -> None:
    """crash-site matching rule (the incidental-crash filter), via judge_signal directly:
    a reached site that matches the prediction confirms; a different site does not."""
    cand = _crash_candidate()
    spec = MockScenarioGenerator().propose(cand)
    disp = _judge_only_dispatcher()

    good = ObservedSignal(
        reached_site="plugin_ric.c:204",
        ric_log="[MOCK] assertion failed at plugin_ric.c:204", ric_alive=False)
    v_good = disp.judge_signal(cand, good, spec)
    assert isinstance(v_good, ConfirmationVerdict)
    assert v_good.confirmed is True and v_good.site_matched is True

    bad = ObservedSignal(
        reached_site="other_handler.c:143",
        ric_log="[MOCK] abort at other_handler.c:143 (incidental)", ric_alive=False)
    v_bad = disp.judge_signal(cand, bad, spec)
    assert isinstance(v_bad, ConfirmationVerdict)
    assert v_bad.confirmed is False, "crash at a non-predicted site must not confirm"
    assert v_bad.site_matched is False


def test_authz_class_loop_confirms_via_real_mino_judgment() -> None:
    """authz (silent) class: loop reaches via the class effect predicate, the REAL
    dispatcher judges the signal through the MINO route and confirms non-interference."""
    cand = _authz_candidate()
    loop = RefineLoop(
        generator=MockScenarioGenerator(),
        runner=MockScenarioRunner(reach_on_attempt=1),  # canned victim-rate-drop reach
        authority=_judge_only_dispatcher(),
        budget=3,
    )
    res = loop.run(cand)
    assert res.reached, "authz candidate should reach via the effect predicate"
    assert isinstance(res.verdict, ConfirmationVerdict)
    assert res.verdict.confirmed is True, "victim-rate collapse + RIC alive should confirm"
    assert res.verdict.oracle == "MINO", f"expected MINO oracle, got {res.verdict.oracle}"
    assert res.verdict.signal_type == "non_interference"


def test_authz_not_confirmed_when_victim_rate_holds() -> None:
    """authz route fails closed: no victim-indication-rate drop -> not confirmed."""
    cand = _authz_candidate()
    spec = MockScenarioGenerator().propose(cand)
    disp = _judge_only_dispatcher()
    held = ObservedSignal(
        ric_log="[MOCK] RIC alive; predicate not met", ric_alive=True,
        measurement={"victim_indication_rate_drop": False, "victim_rate_drop_ratio": 0.0})
    v = disp.judge_signal(cand, held, spec)
    assert isinstance(v, ConfirmationVerdict)
    assert v.confirmed is False, "no non-interference break -> no confirmation"


def main() -> None:
    test_crash_class_loop_confirms_via_real_judgment()
    test_crash_site_mismatch_not_confirmed()
    test_authz_class_loop_confirms_via_real_mino_judgment()
    test_authz_not_confirmed_when_victim_rate_holds()
    print("OK: real-authority integration - all assertions passed "
          "(real judge_signal; no testbed, no network).")


if __name__ == "__main__":
    main()
