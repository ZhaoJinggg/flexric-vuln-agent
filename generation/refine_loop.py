"""RefineLoop — the propose -> run -> reached? -> refine controller (design B §5, §6).

This is the control-flow backbone of autonomous confirmation. Per §6:

    spec = generator.propose(candidate)
    for _ in range(budget):
        observed = runner.run(spec)                 # fresh RIC each attempt
        if predicate.reached(spec, observed):       # §5 predicate + site-matching
            return authority.judge_signal(candidate, observed, spec)  # dispatcher judges the
            #   observed signal (real); a plain ConfirmationAuthority falls back to confirm()
        spec = generator.refine(spec, observed)
    -> honest "not reproduced"

Everything here is deterministic plumbing. The only model call lives behind
``ScenarioGenerator.propose/refine``; the only authoritative verdict lives behind the
``ConfirmationAuthority`` (the existing ``confirmation/dispatcher.py``). The loop itself
decides nothing about whether a bug is real — it just drives the search and hands off.

SAFETY / SCOPE: ships with Mock generator + Mock runner + a stub predicate and a stub
confirmation authority, so the wiring runs with NO live target and NO payload. Run the
dry-run with ``python -m agent_pipeline.generation.refine_loop``.
"""

from __future__ import annotations

import os
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Optional, Protocol, runtime_checkable

from .scenario_generator import MockScenarioGenerator, ScenarioGenerator
from .scenario_runner import MockScenarioRunner, ObservedSignal, ScenarioRunner
from .scenario_spec import ScenarioSpec

if TYPE_CHECKING:  # keep the anthropic-backed agent stack out of import time
    from ..agents.base import Candidate

_SITE_RE = re.compile(r"([A-Za-z0-9_./\-]+\.c):(\d+)")


# ---------------------------------------------------------------------------------------
# Reach predicate (design §5): the loop's objective function — a pluggable interface.
# ---------------------------------------------------------------------------------------
class ReachPredicate(ABC):
    """Decides whether an ObservedSignal means the scenario reached the candidate's
    target. Pluggable so a real coverage/instrumentation predicate (§5.1) can replace the
    stub without touching the loop."""

    @abstractmethod
    def reached(self, spec: ScenarioSpec, observed: ObservedSignal) -> bool: ...


class CrashSiteReachPredicate(ReachPredicate):
    """Stub crash-site predicate (design §5, §8): reached iff the observed crash site
    matches one the candidate predicted. This is the same incidental-crash filter the
    dispatcher applies; a real coverage hook (did execution reach the target function?)
    plugs in here to give silent classes a gradient.

    Prefers the shipped grader ``_crash_site_from_log`` when importable, else a local
    equivalent, so the package still imports without the agent stack.
    """

    def reached(self, spec: ScenarioSpec, observed: ObservedSignal) -> bool:
        if not getattr(observed, "ric_alive", True):
            return True
        site = self._crash_site(observed)
        if not site:
            return False
        predicted = self._predicted(spec)
        if not predicted:
            return bool(site)
        return site in predicted or site.split(":")[0] in predicted

    @staticmethod
    def _crash_site(observed: ObservedSignal) -> str:
        if observed.reached_site:
            return observed.reached_site
        log = observed.ric_log or ""
        try:  # reuse the shipped grader when available
            from ..agents.exploitation_agentic import _crash_site_from_log

            return _crash_site_from_log(log)
        except Exception:  # noqa: BLE001 — local fallback keeps this package standalone
            for line in log.splitlines():
                low = line.lower()
                if any(k in low for k in ("assert", "failed", "sigabrt", "signal ", "segmentation")):
                    m = _SITE_RE.search(line)
                    if m:
                        return f"{os.path.basename(m.group(1))}:{m.group(2)}"
            return ""

    @staticmethod
    def _predicted(spec: ScenarioSpec) -> set[str]:
        pred: set[str] = set()
        t = spec.target
        for s in [t.predicted_site, *t.predicted_sites]:
            if not s:
                continue
            pred.add(s)
            pred.add(s.split(":")[0])
        return pred


class ClassPredicateReachPredicate(ReachPredicate):
    """Stub effect-level predicate (design §5.2) for silent classes: reached iff the
    observed measurement reports the spec's named class predicate as satisfied. A real
    impl computes the effect (e.g. victim indication-rate drop) from live measurement."""

    def reached(self, spec: ScenarioSpec, observed: ObservedSignal) -> bool:
        name = spec.target.class_predicate
        if not name:
            return False
        return bool(observed.measurement.get(name))


class CompositeReachPredicate(ReachPredicate):
    """Route to the right predicate by the spec's target shape: class predicate for silent
    classes, crash-site matching otherwise. This is the default the loop uses."""

    def __init__(self) -> None:
        self._crash = CrashSiteReachPredicate()
        self._effect = ClassPredicateReachPredicate()

    def reached(self, spec: ScenarioSpec, observed: ObservedSignal) -> bool:
        if spec.target.class_predicate:
            return self._effect.reached(spec, observed)
        return self._crash.reached(spec, observed)


# ---------------------------------------------------------------------------------------
# Confirmation authority seam (design §0, §6, §10): the dispatcher stays the final judge.
# ---------------------------------------------------------------------------------------
@runtime_checkable
class ConfirmationAuthority(Protocol):
    """Anything that can render the authoritative verdict for a candidate. The existing
    ``confirmation.dispatcher.ConfirmationDispatcher`` already satisfies this (its
    ``confirm(candidate)`` returns a ``ConfirmationVerdict``)."""

    def confirm(self, candidate: "Candidate") -> Any: ...


@runtime_checkable
class SignalJudge(Protocol):
    """A confirmation authority that can judge an ALREADY-OBSERVED signal WITHOUT running
    the testbed. The real ``confirmation.dispatcher.ConfirmationDispatcher`` satisfies this
    via ``judge_signal(candidate, observed, spec)``. The loop prefers it when present so the
    authoritative verdict is rendered on the very signal the loop already observed, instead
    of re-running the scenario. A plain ``ConfirmationAuthority`` (the Mock) that lacks it
    falls back to ``confirm(candidate)``."""

    def judge_signal(self, candidate: "Candidate", observed: ObservedSignal,
                     spec: Optional[ScenarioSpec] = None) -> Any: ...


@dataclass
class StubVerdict:
    """Lightweight stand-in for ``ConfirmationVerdict`` used by the mock authority so the
    dry-run needs neither the testbed nor the anthropic-backed dispatcher."""

    confirmed: bool
    oracle: str = "StubAuthority"
    signal_type: str = "none"
    evidence: str = ""
    detail: str = ""


class MockConfirmationAuthority:
    """Offline stub authority: echoes a confirmed verdict without running anything. Stands
    in for the real dispatcher in the dry-run only."""

    def confirm(self, candidate: "Candidate") -> StubVerdict:
        return StubVerdict(
            confirmed=True, oracle="StubAuthority(mock)", signal_type="crash",
            evidence=f"[MOCK] would hand spec to dispatcher for {candidate.candidate_id}",
            detail="dry-run stub — real run calls ConfirmationDispatcher.confirm()")


# ---------------------------------------------------------------------------------------
# The controller.
# ---------------------------------------------------------------------------------------
@dataclass
class RefineResult:
    """Outcome of a refine-loop run for one candidate."""

    candidate_id: str
    reached: bool
    status: str                       # "reached" | "budget_exhausted"
    attempts: int
    final_spec: ScenarioSpec
    verdict: Any = None               # ConfirmationVerdict | StubVerdict | None
    observed_history: list[ObservedSignal] = field(default_factory=list)


class RefineLoop:
    """Drives propose -> run -> reached? -> refine under a budget (design §6).

    Dependency-injected seams (all pluggable):
      * ``generator``  — ``ScenarioGenerator`` (Mock by default; real one is LLM-backed).
      * ``runner``     — ``ScenarioRunner``   (Mock by default; real one drives TestbedRunner).
      * ``predicate``  — ``ReachPredicate``   (Composite crash-site/effect stub by default).
      * ``authority``  — ``ConfirmationAuthority`` / ``SignalJudge`` (the real dispatcher,
        which judges the observed signal via ``judge_signal``; Mock in the dry-run).
    """

    def __init__(
        self,
        generator: Optional[ScenarioGenerator] = None,
        runner: Optional[ScenarioRunner] = None,
        predicate: Optional[ReachPredicate] = None,
        authority: Optional[ConfirmationAuthority] = None,
        budget: int = 5,
        on_event: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.generator = generator or MockScenarioGenerator()
        self.runner = runner or MockScenarioRunner()
        self.predicate = predicate or CompositeReachPredicate()
        self.authority = authority or MockConfirmationAuthority()
        self.budget = budget
        self._emit = on_event or (lambda _msg: None)

    def _judge(self, candidate: "Candidate", spec: ScenarioSpec,
               observed: ObservedSignal) -> Any:
        """Hand off to the confirmation authority for the final verdict. A signal-aware
        authority (the real ``ConfirmationDispatcher``, a ``SignalJudge``) judges the
        PROVIDED observation via ``judge_signal(candidate, observed, spec)`` — no testbed
        run, the judgment is applied to the signal the loop already observed. A plain
        ``ConfirmationAuthority`` (the Mock) falls back to ``confirm(candidate)``. The loop
        itself never decides the verdict."""
        judge = getattr(self.authority, "judge_signal", None)
        if callable(judge):
            return judge(candidate, observed, spec)
        return self.authority.confirm(candidate)

    def run(self, candidate: "Candidate") -> RefineResult:
        self._emit(f"[candidate {candidate.candidate_id}] pattern={candidate.pattern_id} "
                   f"budget={self.budget}")
        spec = self.generator.propose(candidate)
        self._emit(f"  propose -> {spec.summary()}")

        observed_history: list[ObservedSignal] = []
        for attempt in range(1, self.budget + 1):
            observed = self.runner.run(spec)
            observed_history.append(observed)
            self._emit(f"  attempt {attempt}: run  -> {observed.summary()}")

            if self.predicate.reached(spec, observed):
                self._emit(f"  attempt {attempt}: reached? YES -> handing to confirmation authority")
                verdict = self._judge(candidate, spec, observed)
                self._emit(f"  verdict -> confirmed={getattr(verdict, 'confirmed', '?')} "
                           f"oracle={getattr(verdict, 'oracle', '?')} "
                           f"evidence={getattr(verdict, 'evidence', '')!r}")
                return RefineResult(
                    candidate_id=candidate.candidate_id, reached=True, status="reached",
                    attempts=attempt, final_spec=spec, verdict=verdict,
                    observed_history=observed_history)

            self._emit(f"  attempt {attempt}: reached? no  -> refine")
            spec = self.generator.refine(spec, observed)
            self._emit(f"  refine  -> {spec.summary()}")

        self._emit(f"  budget exhausted after {self.budget} attempts -> not reproduced (honest)")
        return RefineResult(
            candidate_id=candidate.candidate_id, reached=False, status="budget_exhausted",
            attempts=self.budget, final_spec=spec, verdict=None,
            observed_history=observed_history)


def _demo() -> RefineResult:
    """Self-contained dry-run: Mock generator + Mock runner + stub authority on one
    sample Candidate. Prints the full propose->observe->refine->verdict flow. No model,
    no testbed, no payload. Imported-and-called by tests/test_refine_loop_dryrun.py too."""
    # Build a minimal Candidate without importing the anthropic-backed base module.
    try:
        from ..agents.base import Candidate
        cand = Candidate(
            candidate_id="DEMO-001", pattern_id="PB3", entry_point="e2ap",
            file_path="src/ric/plugin_ric.c", function_name="handle_indication",
            line_number=204,
            description="unchecked reference reachable via plugin_ric.c:204")
    except Exception:  # pragma: no cover - fallback keeps the demo standalone
        from dataclasses import dataclass as _dc, field as _f

        @_dc
        class Candidate:  # type: ignore[no-redef]
            candidate_id: str = "DEMO-001"
            pattern_id: str = "PB3"
            file_path: str = "src/ric/plugin_ric.c"
            function_name: str = "handle_indication"
            line_number: int | None = 204
            description: str = "unchecked reference reachable via plugin_ric.c:204"
        cand = Candidate()

    print("=" * 78)
    print("RefineLoop DRY-RUN (mocks only; no live target, no payload)")
    print("=" * 78)
    loop = RefineLoop(
        runner=MockScenarioRunner(reach_on_attempt=3),  # miss x2, reach on attempt 3
        budget=5,
        on_event=print,
    )
    result = loop.run(cand)
    print("-" * 78)
    print(f"RESULT: reached={result.reached} status={result.status} "
          f"attempts={result.attempts} final_rev={result.final_spec.revision}")
    print("spec history:")
    for h in result.final_spec.history:
        print(f"    - {h}")
    print("=" * 78)
    return result


if __name__ == "__main__":
    _demo()
