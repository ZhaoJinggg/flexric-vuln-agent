"""ScenarioRunner — the thin seam that executes a ScenarioSpec and returns what the
orchestrator observed (design B §3, §6, §10).

In the real system this resolves a ``ScenarioSpec`` into the existing ``TestbedRunner``
primitives, runs it against a FRESH RIC, and reports the RIC's own observable signal.
Confirmation is still the dispatcher's job; this only produces the OBSERVATION the reach
predicate (§5) and, ultimately, the dispatcher judge against.

This module ships:
  * ``ObservedSignal`` — the observation data structure (site / log / measurement).
  * ``ScenarioRunner`` — the abstract execution interface.
  * ``MockScenarioRunner`` — a canned, offline runner that touches NO live target. It is
    scriptable to "miss" for the first K attempts then "reach" the predicted site, so the
    refine loop runs end-to-end deterministically without a testbed.
"""

from __future__ import annotations

import os
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional

from .scenario_spec import ScenarioSpec

_SITE_RE = re.compile(r"([A-Za-z0-9_./\-]+\.c):(\d+)")
_MINO_ENGINES = {"missing_identity_validation", "missing_ownership_check"}
_MEASUREMENT_ENGINES = {"unbounded_allocation", "residual_state"}
_MINO_DROP_THRESHOLD = 0.5


@dataclass
class ObservedSignal:
    """What the orchestrator observes after running a spec on a fresh RIC.

    Field choice mirrors what the dispatcher's oracles read: ``reached_site`` /
    ``ric_log`` feed the crash-site grader; ``measurement`` feeds the MeasurementOracle /
    MINO effect predicates; ``ric_alive`` distinguishes crash from silent classes.
    """

    reached_site: str = ""                       # "file.c:line" seen in the RIC log, or ""
    ric_log: str = ""                            # RIC-side log text (what LogJudge would read)
    ric_alive: bool = True                       # False only on a real abort (crash classes)
    measurement: dict[str, Any] = field(default_factory=dict)  # rates / counts for §5 predicates
    attempt: int = 0                             # which refine attempt produced this signal
    raw: dict[str, Any] = field(default_factory=dict)          # opaque runner detail
    note: str = ""

    def summary(self) -> str:
        site = self.reached_site or "(no site)"
        return (f"ObservedSignal(attempt={self.attempt}, site={site}, "
                f"ric_alive={self.ric_alive}, measurement={self.measurement or '{}'})")


class ScenarioRunner(ABC):
    """Abstract scenario executor (design §10). The real impl drives ``TestbedRunner``."""

    @abstractmethod
    def run(self, spec: ScenarioSpec) -> ObservedSignal:
        """Execute ``spec`` against a fresh RIC and return the observed signal."""


class MockScenarioRunner(ScenarioRunner):
    """Canned, offline runner — NEVER touches WSL / the RIC / the network.

    Behaviour is deterministic and scriptable:
      * returns a non-matching signal for the first ``reach_on_attempt - 1`` calls,
      * returns a signal at the spec's predicted site (or satisfying the class predicate)
        from attempt ``reach_on_attempt`` onward.
    This lets the dry-run demonstrate propose -> observe -> refine -> reach without any
    real target. Set ``reach_on_attempt`` larger than the loop budget to simulate a
    "not reproduced" run.
    """

    def __init__(self, reach_on_attempt: int = 2) -> None:
        self.reach_on_attempt = reach_on_attempt
        self._calls = 0

    def run(self, spec: ScenarioSpec) -> ObservedSignal:
        self._calls += 1
        attempt = self._calls
        predicted = spec.target.predicted_site or (
            spec.target.predicted_sites[0] if spec.target.predicted_sites else "")

        if attempt < self.reach_on_attempt:
            # A miss: either an incidental/other site (crash classes) or an under-threshold
            # measurement (silent classes). Canned, abstract, no payload.
            if spec.target.class_predicate:
                meas = {spec.target.class_predicate: False, "victim_rate_drop_ratio": 0.0}
                return ObservedSignal(
                    reached_site="", ric_log="[MOCK] RIC alive; predicate not met",
                    ric_alive=True, measurement=meas, attempt=attempt,
                    note="mock miss (silent class, predicate below threshold)")
            return ObservedSignal(
                reached_site="other_handler.c:143",
                ric_log="[MOCK] abort at other_handler.c:143 (incidental)",
                ric_alive=False, attempt=attempt,
                note="mock miss (crash at a non-predicted site)")

        # A reach.
        if spec.target.class_predicate:
            meas = {spec.target.class_predicate: True, "victim_rate_drop_ratio": 0.92}
            return ObservedSignal(
                reached_site="", ric_log="[MOCK] RIC alive; class predicate satisfied",
                ric_alive=True, measurement=meas, attempt=attempt,
                note="mock reach (silent class predicate met)")
        return ObservedSignal(
            reached_site=predicted,
            ric_log=f"[MOCK] assertion failed at {predicted}",
            ric_alive=False, attempt=attempt,
            note="mock reach (crash at the predicted site)")


def _extract_crash_site(log: str) -> str:
    try:
        from ..agents.exploitation_agentic import _crash_site_from_log
        return _crash_site_from_log(log)
    except Exception:
        for line in log.splitlines():
            low = line.lower()
            if any(k in low for k in ("assert", "failed", "sigabrt", "signal ", "segmentation")):
                m = _SITE_RE.search(line)
                if m:
                    return f"{os.path.basename(m.group(1))}:{m.group(2)}"
        return ""


def _parse_measurement_markers(poc_stdout: str) -> dict[str, Any]:
    measurement: dict[str, Any] = {}
    m = re.search(r"@@DOS_CONNECTED=(\d+)@@", poc_stdout)
    if m:
        measurement["dos_connected"] = int(m.group(1))
    m = re.search(r"@@DOS_REQUESTED=(\d+)@@", poc_stdout)
    if m:
        measurement["dos_requested"] = int(m.group(1))
        if measurement.get("dos_connected", 0) >= 5:
            measurement["allocation_count_exceeds_cap"] = True
    m1 = re.search(r"@@XAPP_ID_1=(-?\d+)@@", poc_stdout)
    m2 = re.search(r"@@XAPP_ID_2=(-?\d+)@@", poc_stdout)
    if m1 and m2:
        xid1, xid2 = int(m1.group(1)), int(m2.group(1))
        measurement["xapp_id_1"] = xid1
        measurement["xapp_id_2"] = xid2
        if xid2 > xid1 >= 0:
            measurement["identifier_advances_without_cleanup"] = True
    return measurement


class LiveScenarioRunner(ScenarioRunner):
    """Executes a ScenarioSpec against the live FlexRIC testbed via TestbedRunner.

    Maps the spec's engine class to the matching PoC template (poc_builder),
    compiles and runs it on a fresh RIC, and translates the TestbedResult into
    an ObservedSignal. MINO-class candidates are routed to the dual-xApp
    non-interference harness (run_mino) instead.
    """

    def __init__(
        self,
        testbed_runner: Any = None,
        wsl_distro: str = "Ubuntu-22.04",
        mino_victim_dur: int = 20,
    ) -> None:
        self._testbed = testbed_runner
        self._wsl_distro = wsl_distro
        self._mino_dur = mino_victim_dur
        self._attempt = 0

    def run(self, spec: ScenarioSpec) -> ObservedSignal:
        self._attempt += 1
        if spec.engine in _MINO_ENGINES:
            return self._run_mino(spec)
        return self._run_poc(spec)

    def _get_testbed(self) -> Any:
        if self._testbed is None:
            from ..testbed.runner import TestbedRunner
            self._testbed = TestbedRunner()
        return self._testbed

    def _run_poc(self, spec: ScenarioSpec) -> ObservedSignal:
        from ..testbed.poc_builder import engine_key, get_poc_for_candidate

        cand_dict = {
            "candidate_id": spec.candidate_id,
            "pattern_id": spec.pattern_id,
            "verdict_type": "state_change" if spec.target.class_predicate else "crash",
            "description": "",
        }
        c_source, poc_name, need_agent, needs_asn = get_poc_for_candidate(cand_dict)
        if not c_source:
            return ObservedSignal(
                attempt=self._attempt,
                note=f"no PoC template for engine={spec.engine}",
            )

        testbed = self._get_testbed()
        result = testbed.execute_poc_full(
            c_source,
            poc_name=f"{spec.candidate_id}_gen_{self._attempt}",
            need_agent=need_agent,
            needs_asn=needs_asn,
        )
        return self._testbed_result_to_signal(result)

    def _testbed_result_to_signal(self, result: Any) -> ObservedSignal:
        ric_log = result.ric_stdout or ""
        poc_stdout = result.poc_stdout or ""
        site = _extract_crash_site(ric_log)
        ric_alive = result.ric_exit_code in (None, 0)
        measurement = _parse_measurement_markers(poc_stdout)

        return ObservedSignal(
            reached_site=site,
            ric_log=ric_log,
            ric_alive=ric_alive,
            measurement=measurement,
            attempt=self._attempt,
            raw={
                "poc_stdout": poc_stdout,
                "ric_exit_code": result.ric_exit_code,
                "poc_exit_code": result.poc_exit_code,
            },
            note="generic class starter executed; spec.setup/trigger NOT run (see review #1)",
        )

    def _run_mino(self, spec: ScenarioSpec) -> ObservedSignal:
        from ..run_mino import run as run_mino

        r = run_mino(self._mino_dur, self._wsl_distro)
        v = r.get("verdict", {})
        confirmed = bool(v.get("confirmed"))
        drop_ratio = v.get("drop_ratio", 0.0) or 0.0
        rate_ctrl = v.get("victim_rate_control")
        rate_atk = v.get("victim_rate_attack")
        ric_alive = bool(r.get("ric_alive", True))

        pred_name = spec.target.class_predicate or "victim_indication_rate_drop"
        measurement: dict[str, Any] = {
            pred_name: confirmed,
            "victim_indication_rate_drop": confirmed,
            "victim_rate_drop_ratio": float(drop_ratio),
        }
        if rate_ctrl is not None:
            measurement["victim_rate_control"] = rate_ctrl
        if rate_atk is not None:
            measurement["victim_rate_attack"] = rate_atk

        ev = ""
        if rate_ctrl is not None and rate_atk is not None:
            ev = (f"victim rate {rate_ctrl} -> {rate_atk} ind/s "
                  f"({round(float(drop_ratio) * 100)}% lost), RIC alive={ric_alive}")
        elif drop_ratio:
            ev = f"victim rate drop {round(float(drop_ratio) * 100)}%, RIC alive={ric_alive}"

        return ObservedSignal(
            reached_site="",
            ric_log=ev,
            ric_alive=ric_alive,
            measurement=measurement,
            attempt=self._attempt,
            raw=dict(r),
            note="MINO dual-xApp harness",
        )
