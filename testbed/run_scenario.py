"""Run an AttackScenario against the live FlexRIC testbed.

Bridges the generic session library (stateful_session.py) to the existing
TestbedRunner: compile the generated C → execute → parse result → oracle.
Supports crash, measurement, and noninterference (MINO) oracles.

$0 cost — no LLM calls.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict
from pathlib import Path
from typing import Optional

from agent_pipeline.testbed.stateful_session import (
    AttackScenario,
    SessionBuilder,
    build_scenario,
)
from agent_pipeline.testbed.runner import TestbedRunner, TestbedResult
from agent_pipeline.confirmation.measurement_oracle import MeasurementOracle
from agent_pipeline.confirmation.state_trace import StateTrace
from agent_pipeline.confirmation.noninterference_oracle import NonInterferenceOracle


DEFAULT_OUT = Path(__file__).resolve().parent.parent / "results"


def run_scenario(
    scenario: AttackScenario,
    *,
    wsl_distro: str = "Ubuntu-22.04",
    poc_timeout: int = 30,
    out_path: Optional[Path] = None,
) -> dict:
    """Compile and run a scenario-generated PoC, return structured result.

    The oracle used depends on ``scenario.oracle``:
      - ``"crash"``: confirms if the RIC process died.
      - ``"measurement"``: uses MeasurementOracle + StateTrace distance.

    Returns a dict compatible with the existing result JSON format.
    """
    c_source = build_scenario(scenario)
    poc_name = f"poc_{scenario.name}"

    runner = TestbedRunner(poc_timeout=poc_timeout)
    result = runner.execute_poc_full(
        c_source, poc_name=poc_name,
        need_agent=scenario.need_agent, needs_asn=True,
    )

    verdict: dict = {
        "scenario": scenario.name,
        "description": scenario.description,
        "oracle": scenario.oracle,
        "poc_compiled": result.poc_compiled,
        "poc_ran": result.poc_ran,
        "poc_stdout": result.poc_stdout,
    }

    if not result.poc_compiled:
        verdict["confirmed"] = False
        verdict["error"] = result.poc_compile_error or result.error
        _save(verdict, out_path, scenario.name)
        return verdict

    if not result.executed:
        verdict["confirmed"] = False
        verdict["error"] = result.error
        _save(verdict, out_path, scenario.name)
        return verdict

    verdict["ric_exit_code"] = result.ric_exit_code
    verdict["ric_teardown_exit_code"] = result.ric_teardown_exit_code
    verdict["ric_log_tail"] = result.ric_stdout[-500:] if result.ric_stdout else ""

    if scenario.oracle == "crash":
        verdict.update(_judge_crash(result))
    elif scenario.oracle == "measurement":
        verdict.update(_judge_measurement(result, scenario.name))
    elif scenario.oracle == "noninterference":
        verdict["confirmed"] = False
        verdict["note"] = (
            "noninterference oracle requires the MINO orchestration layer. "
            "Use run_scenario_mino() for needs_victim=True scenarios."
        )
    else:
        verdict["confirmed"] = False
        verdict["note"] = f"Oracle '{scenario.oracle}' not wired to run_scenario yet"

    _save(verdict, out_path, scenario.name)
    return verdict


def run_scenario_mino(
    scenario: AttackScenario,
    *,
    wsl_distro: str = "Ubuntu-22.04",
    out_path: Optional[Path] = None,
) -> dict:
    """Run a noninterference (MINO) scenario via the differential orchestration.

    Compiles the scenario's generated C as the attacker PoC, then delegates to
    ``run_mino.run_with_attacker()`` which manages the control/test phases and
    the victim xApp lifecycle.

    Returns the same verdict structure as ``run_mino.run_with_attacker()``.
    """
    from agent_pipeline.runners.run_mino import run_with_attacker

    c_source = build_scenario(scenario)
    poc_name = f"poc_{scenario.name}"
    victim_dur = scenario.victim_duration

    result = run_with_attacker(
        attacker_c_source=c_source,
        victim_dur=victim_dur,
        wsl_distro=wsl_distro,
        needs_asn=True,
        poc_name=poc_name,
    )

    result["scenario"] = scenario.name
    result["scenario_description"] = scenario.description
    result["oracle"] = "noninterference"
    result["generated_by"] = "generic_session_library"

    _save(result, out_path, scenario.name)
    return result


def _judge_crash(result: TestbedResult) -> dict:
    """Crash oracle: did the RIC die?"""
    crashed = result.ric_exit_code is not None and result.ric_exit_code != 0
    crash_site = ""
    for pat in [
        r"([\w_]+\.c):(\d+).*assert",
        r"Assertion.*failed.*([\w_]+\.c):(\d+)",
    ]:
        m = re.search(pat, result.ric_stdout or "", re.IGNORECASE)
        if m:
            crash_site = f"{m.group(1)}:{m.group(2)}"
            break
    return {
        "confirmed": crashed,
        "crash_site": crash_site,
        "evidence": f"RIC crashed at {crash_site}" if crashed else "RIC survived",
    }


def _judge_measurement(result: TestbedResult, pattern_id: str) -> dict:
    """Measurement oracle + StateTrace distance for silent/stateful bugs."""
    ric_alive = result.ric_exit_code is None or result.ric_exit_code == 0
    poc_out = result.poc_stdout or ""
    ric_log = result.ric_stdout or ""

    # Check for the PoC's own confirmation markers
    confirmed_by_poc = "@@CONFIRMED" in poc_out

    # MeasurementOracle for dense signal
    oracle = MeasurementOracle()
    try:
        mv = oracle.judge(
            pattern_id=pattern_id,
            poc_stdout=poc_out,
            ric_alive=ric_alive,
            ric_log=ric_log,
        )
        return {
            "confirmed": confirmed_by_poc or mv.confirmed,
            "signal_type": mv.signal_type,
            "evidence": mv.evidence or poc_out[:300],
            "distance": mv.distance,
            "measurements": mv.measurements,
        }
    except Exception as e:
        return {
            "confirmed": confirmed_by_poc,
            "evidence": poc_out[:300],
            "oracle_error": str(e),
        }


def _save(verdict: dict, out_path: Optional[Path], name: str) -> None:
    if out_path is None:
        out_path = DEFAULT_OUT / f"scenario_{name}.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(verdict, indent=2, default=str), encoding="utf-8")
