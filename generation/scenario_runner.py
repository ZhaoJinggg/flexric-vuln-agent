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
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional

from .scenario_spec import ScenarioSpec

_SITE_RE = re.compile(r"([A-Za-z0-9_./\-]+\.c):(\d+)")
_MINO_ENGINES = {"missing_identity_validation", "missing_ownership_check"}
_MEASUREMENT_ENGINES = {"unbounded_allocation", "residual_state"}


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


# ---------------------------------------------------------------------------
# Spec → C compilation (review finding #1): translate spec.setup + spec.trigger
# into parameterized C source so each refine attempt runs DIFFERENT code.
# ---------------------------------------------------------------------------

def _extract_attack_params(
    setup: list, trigger: list,
) -> dict[str, Any]:
    """Extract concrete attack parameters from spec.setup + spec.trigger."""
    p: dict[str, Any] = {
        "xapp_id": 9999,
        "ric_requestor_id": 9999,
        "ran_function_id": 148,
        "num_connections": 10,
        "node_nb_id": 1,
        "message_types": [],
        "lifecycle_events": [],
    }

    def _int(v: Any, d: int) -> int:
        try:
            return int(v)
        except (ValueError, TypeError):
            return d

    for s in setup:
        sp = s.params
        if s.kind == "register_e2_node":
            p["ran_function_id"] = _int(sp.get("func_id"), p["ran_function_id"])
        elif s.kind == "set_identifier":
            p["xapp_id"] = _int(
                sp.get("xapp_id", sp.get("forged_xapp_id")), p["xapp_id"])
            p["ric_requestor_id"] = _int(
                sp.get("ric_request_id", sp.get("ric_requestor_id")),
                p["ric_requestor_id"])

    for s in trigger:
        sp = s.params
        if s.kind == "send_e2_message":
            mt = sp.get("message_type", "")
            if mt:
                p["message_types"].append(mt)
            f = sp.get("fields", {})
            if not isinstance(f, dict):
                f = {}
            p["xapp_id"] = _int(
                f.get("xapp_id", f.get("forged_xapp_id")), p["xapp_id"])
            p["ric_requestor_id"] = _int(
                f.get("ric_requestor_id",
                       f.get("ricRequestorID", f.get("ric_req_id"))),
                p["ric_requestor_id"])
            p["ran_function_id"] = _int(
                f.get("ran_function_id", f.get("ranFunctionID")),
                p["ran_function_id"])
            p["num_connections"] = _int(
                f.get("num_connections", f.get("connection_count")),
                p["num_connections"])
            p["node_nb_id"] = _int(
                f.get("node_id", f.get("nb_id", f.get("gnb_id"))),
                p["node_nb_id"])
        elif s.kind == "lifecycle_event":
            ev = sp.get("event", "")
            if ev:
                p["lifecycle_events"].append(ev)
    return p


def _strip_includes(code: str) -> str:
    return "\n".join(
        line for line in code.splitlines()
        if not line.strip().startswith("#include")
    )


def _compile_e42_forged_id(
    params: dict, pname: str, desc: str, tgt: str,
) -> tuple[str, str, bool, bool] | None:
    from ..testbed.poc_skeletons import CODEC_EXAMPLES, fill_skeleton

    base = CODEC_EXAMPLES.get("missing_identity_validation", "")
    if not base:
        return None
    func = _strip_includes(base)
    func = func.replace(
        "ricRequestorID = 9999",
        f"ricRequestorID = {params['ric_requestor_id']}")
    func = func.replace(
        "RANfunctionID = 148",
        f"RANfunctionID = {params['ran_function_id']}")

    call = (
        f"    long forged_id = {params['xapp_id']};\n"
        f'    printf("[poc] forged xapp_id=%ld (ours=%ld)\\n",'
        f" forged_id, my_xapp_id);\n"
        f"    send_forged_e42_sub_delete(forged_id);\n"
        f"    usleep(2000000);\n"
    )
    src = fill_skeleton(
        "missing_identity_validation",
        attack_function=func, attack_call=call,
        description=desc, target_path=tgt,
    )
    return src, pname, True, True


def _compile_e2_forged_response(
    params: dict, pname: str, desc: str, tgt: str,
) -> tuple[str, str, bool, bool] | None:
    from ..testbed.poc_skeletons import CODEC_EXAMPLES, fill_skeleton

    base = CODEC_EXAMPLES.get("unchecked_reference", "")
    if not base:
        return None
    func = _strip_includes(base)
    func = func.replace(
        "ricRequestorID = 9999",
        f"ricRequestorID = {params['ric_requestor_id']}")
    func = func.replace(
        "RANfunctionID = 148",
        f"RANfunctionID = {params['ran_function_id']}")

    call = (
        f'    printf("[poc] forged Sub Response:'
        f" ric_req_id={params['ric_requestor_id']}\\n\");\n"
        f"    send_forged_sub_response();\n"
        f"    usleep(2000000);\n"
    )
    src = fill_skeleton(
        "unchecked_reference",
        attack_function=func, attack_call=call,
        description=desc, target_path=tgt,
    )
    return src, pname, False, True


def _compile_e2_truncated(
    params: dict, pname: str, desc: str, tgt: str,
) -> tuple[str, str, bool, bool] | None:
    from ..testbed.poc_skeletons import CODEC_EXAMPLES, fill_skeleton

    base = CODEC_EXAMPLES.get("absent_field", "")
    if not base:
        return None
    func = _strip_includes(base)
    call = (
        '    printf("[poc] Sending truncated message\\n");\n'
        "    send_truncated_message();\n"
        "    usleep(2000000);\n"
    )
    src = fill_skeleton(
        "absent_field",
        attack_function=func, attack_call=call,
        description=desc, target_path=tgt,
    )
    return src, pname, False, True


def _compile_dup_e2(
    params: dict, pname: str,
) -> tuple[str, str, bool, bool]:
    from ..testbed.poc_builder import build_duplicate_e2_setup_poc
    src = build_duplicate_e2_setup_poc()
    rf = params["ran_function_id"]
    if rf != 148:
        src = src.replace(
            "ranFunctionID = 148;  /* KPM */",
            f"ranFunctionID = {rf};")
    return src, pname, True, True


def _compile_unbounded(
    params: dict, pname: str,
) -> tuple[str, str, bool, bool]:
    from ..testbed.poc_builder import build_unbounded_alloc_poc
    src = build_unbounded_alloc_poc()
    n = params["num_connections"]
    if n != 10:
        src = src.replace(
            "#define NUM_CONNECTIONS 10",
            f"#define NUM_CONNECTIONS {n}")
    return src, pname, True, True


def _compile_residual(
    params: dict, pname: str,
) -> tuple[str, str, bool, bool]:
    from ..testbed.poc_builder import build_residual_state_poc
    src = build_residual_state_poc()
    events = params.get("lifecycle_events", [])
    has_abrupt = any(e in ("abrupt_close", "disconnect") for e in events)
    if not has_abrupt:
        # LLM chose clean shutdown instead of RST — remove SO_LINGER hack
        src = src.replace(
            "    struct linger lg = {1, 0}; /* immediate RST */\n"
            "    setsockopt(fd1, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));\n",
            "    /* clean shutdown (no RST) */\n")
    rf = params["ran_function_id"]
    if rf != 148:
        src = src.replace(
            "ranFunctionID = 148;", f"ranFunctionID = {rf};",
        )
    return src, pname, True, True


def _compile_full_gen(
    spec: ScenarioSpec, pname: str,
) -> tuple[str, str, bool, bool] | None:
    """Compile LLM-generated C code from trigger params into runnable source.

    The LLM stores its C output in the first SEND_E2_MESSAGE step's params:
      c_full_source  → complete C program (bypass skeleton)
      c_attack_function + c_attack_call → inject into skeleton via fill_skeleton
    """
    all_params: dict = {}
    for step in spec.setup:
        all_params.update(step.params)
    for step in spec.trigger:
        all_params.update(step.params)

    full_src = all_params.get("c_full_source", "")
    if full_src:
        from ..testbed.poc_skeletons import infer_poc_metadata
        need_agent, needs_asn = infer_poc_metadata(spec.engine)
        return full_src, pname, need_agent, needs_asn

    c_func = all_params.get("c_attack_function", "")
    c_call = all_params.get("c_attack_call", "")
    if c_func and c_call:
        from ..testbed.poc_skeletons import fill_skeleton, infer_poc_metadata

        engine = spec.engine
        tgt = spec.target.predicted_site or ""
        desc = f"Full-gen: {spec.candidate_id} rev={spec.revision}"

        src = fill_skeleton(
            engine,
            attack_function=c_func,
            attack_call=c_call,
            description=desc,
            target_path=tgt,
        )
        need_agent, needs_asn = infer_poc_metadata(engine)
        return src, pname, need_agent, needs_asn

    return None


def _compile_mino_attacker(
    spec: ScenarioSpec,
) -> tuple[str, str, bool, bool] | None:
    """Compile the per-candidate ATTACKER PoC for an authorization (MINO) candidate — the
    cross-principal operation this candidate predicts, NOT the fixed 37233 second-xApp.

    Priority: full-gen (LLM-authored C in the trigger) first, else the forged-identity E42
    sub-delete builder with this scenario's numeric params. The attacker must carry the
    VICTIM's RIC Request ID (predictably 1 for the first subscription) so the delete hits the
    victim's subscription (the silent 37233 path) rather than a non-existent id (the crash
    path); the scenario generator is responsible for setting ``ric_requestor_id`` accordingly.
    """
    pname = f"poc_{spec.candidate_id}_mino_r{spec.revision}"
    try:
        fg = _compile_full_gen(spec, pname)
        if fg:
            return fg
    except Exception as exc:  # noqa: BLE001
        print(f"[ScenarioRunner] WARN: MINO full-gen failed for {spec.candidate_id}: {exc}",
              file=sys.stderr)
    params = _extract_attack_params(spec.setup, spec.trigger)
    # The victim in the MINO harness is always the KPM monitor, whose first subscription gets
    # RIC Request ID (requestorID=1, instanceID=0) on RAN function 2. A cross-principal attack
    # confirms by non-interference only if it targets THAT subscription; a non-existent id hits
    # the "not found" assert (the crash regime, a different class). So default to the victim's
    # ids unless the scenario explicitly set a plausible victim id of its own.
    if params.get("ric_requestor_id", 9999) in (9999, 0):
        params["ric_requestor_id"] = 1
    if params.get("ran_function_id", 148) == 148:
        params["ran_function_id"] = 2
    desc = f"MINO attacker: {spec.candidate_id} rev={spec.revision}"
    tgt = spec.target.predicted_site or ""
    try:
        return _compile_e42_forged_id(params, pname, desc, tgt)
    except Exception as exc:  # noqa: BLE001
        print(f"[ScenarioRunner] WARN: MINO attacker compile failed for "
              f"{spec.candidate_id}: {exc}", file=sys.stderr)
    return None


def _compile_spec_to_c(
    spec: ScenarioSpec,
) -> tuple[str, str, bool, bool] | None:
    """Compile spec into C source for the testbed.

    Priority:
      1. Full-gen: LLM-generated C code in trigger params (structural variation)
      2. Spec-compiled: numeric params substituted into existing builders
    """
    engine = spec.engine
    if engine in _MINO_ENGINES:
        return None

    pname = f"poc_{spec.candidate_id}_r{spec.revision}"

    # Try full-gen first (LLM-generated C code)
    try:
        full_gen = _compile_full_gen(spec, pname)
        if full_gen:
            return full_gen
    except Exception as exc:
        print(f"[ScenarioRunner] WARN: full-gen compilation failed for "
              f"{spec.candidate_id}: {exc}", file=sys.stderr)

    # Fall back to numeric-param compilation
    params = _extract_attack_params(spec.setup, spec.trigger)
    desc = f"Spec-compiled: {spec.candidate_id} rev={spec.revision}"
    tgt = spec.target.predicted_site or ""

    try:
        if engine == "unchecked_reference":
            return _compile_e2_forged_response(params, pname, desc, tgt)
        if engine == "absent_field":
            return _compile_e2_truncated(params, pname, desc, tgt)
        if engine == "duplicate_e2_node":
            return _compile_dup_e2(params, pname)
        if engine == "unbounded_allocation":
            return _compile_unbounded(params, pname)
        if engine == "residual_state":
            return _compile_residual(params, pname)
    except Exception as exc:
        print(f"[ScenarioRunner] WARN: numeric compilation failed for "
              f"{spec.candidate_id} engine={engine}: {exc}", file=sys.stderr)
    return None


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
        compiled = _compile_spec_to_c(spec)
        if compiled:
            c_source, poc_name, need_agent, needs_asn = compiled
            # Detect whether full-gen (LLM C code) or numeric-param compilation
            has_c = any(
                step.params.get("c_attack_function") or step.params.get("c_full_source")
                for step in spec.trigger
            )
            mode = "full-gen" if has_c else "spec-compiled"
            note = f"{mode} (engine={spec.engine}, rev={spec.revision})"
        else:
            from ..testbed.poc_builder import get_poc_for_candidate
            cand_dict = {
                "candidate_id": spec.candidate_id,
                "pattern_id": spec.pattern_id,
                "verdict_type": (
                    "state_change" if spec.target.class_predicate else "crash"
                ),
                "description": "",
            }
            c_source, poc_name, need_agent, needs_asn = get_poc_for_candidate(
                cand_dict
            )
            note = f"generic fallback (engine={spec.engine}, spec compilation failed)"
            print(
                f"[LiveScenarioRunner] WARN: spec compilation failed for "
                f"{spec.candidate_id}; using generic template",
                file=sys.stderr,
            )

        if not c_source:
            return ObservedSignal(
                attempt=self._attempt,
                note=f"no PoC for engine={spec.engine}",
            )

        testbed = self._get_testbed()
        result = testbed.execute_poc_full(
            c_source,
            poc_name=f"{spec.candidate_id}_gen_{self._attempt}",
            need_agent=need_agent,
            needs_asn=needs_asn,
        )
        signal = self._testbed_result_to_signal(result)
        signal.note = note
        return signal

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
            note="",
        )

    def _run_mino(self, spec: ScenarioSpec) -> ObservedSignal:
        """Per-candidate non-interference: compile the ATTACKER from this candidate's own
        scenario (not the fixed 37233 second-xApp) and measure the victim's stream against
        it. Falls back to the fixed dual-xApp harness only if the generated attacker will
        not compile, so an authorization candidate is still attempted."""
        from ..runners.run_mino import run_with_attacker, run as run_mino_fixed

        run_note = "MINO per-candidate attacker"
        r = None
        compiled = _compile_mino_attacker(spec)
        if compiled:
            c_source, _pname, _need_agent, needs_asn = compiled
            r = run_with_attacker(
                c_source, self._mino_dur, self._wsl_distro,
                needs_asn=needs_asn, poc_name=f"{spec.candidate_id}_mino_atk")
            if not r.get("compile_ok"):
                print(f"[LiveScenarioRunner] MINO attacker for {spec.candidate_id} did not "
                      f"compile; falling back to fixed harness", file=sys.stderr)
                r = None
        if r is None:
            r = run_mino_fixed(self._mino_dur, self._wsl_distro)
            run_note = "MINO dual-xApp harness (fixed fallback)"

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
            note=run_note,
        )
