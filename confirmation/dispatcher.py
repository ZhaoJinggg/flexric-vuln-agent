"""iFinder-aligned confirmation dispatcher.

In iFinder, the model only WRITES the PoC; the orchestrator CONFIRMS by running it and
judging the target's own logs (crash-regex -> single-turn LogJudge that must quote a real
log line). Confirmation is never a model self-report. This dispatcher brings our pipeline
back to that design and extends the oracle stack so each bug class is judged by the
witness that can actually see it:

    Layer 1  CrashDetector        exit code + RIC crash log (syntactic / semantic aborts)
    Layer 2  LogJudge             single-turn LLM over the RIC log, must quote evidence
    Layer 3  MeasurementOracle    DoS / resource / residual-state (no crash to cite)
    Layer 4  NonInterferenceOracle (MINO)  cross-principal authorization: no crash, no log

Routing is by the candidate's pattern engine. The authorization class (PD1 forged
identity, PD2 missing ownership) leaves the RIC alive and writes no distinguishing log
line, so a crash-based confirmer either misses it or mis-attributes an incidental crash;
here it is routed to MINO's differential dual-xApp measurement instead. Every verdict is
derived from the RIC's own behavior, not from anything the model says.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from ..agents.base import Candidate
from ..agents.exploitation_agentic import _crash_site_from_log, _predicted_sites
from ..testbed.poc_builder import engine_key, get_poc_for_candidate

# Engines whose bug leaves no crash: route away from the crash layers.
_MINO_ENGINES = {"missing_identity_validation", "missing_ownership_check"}
_MEASUREMENT_ENGINES = {"unbounded_allocation", "residual_state"}


@dataclass
class ConfirmationVerdict:
    confirmed: bool
    layer: int                 # 1 CrashDetector | 2 LogJudge | 3 MeasurementOracle | 4 MINO | 0 none
    oracle: str                # human-readable oracle name
    signal_type: str           # "crash" | "audit"/"state"/... | "dos" | "residual_state" | "non_interference" | "none"
    evidence: str              # a real RIC-side line / measurement the verdict rests on
    crash_site: str = ""       # file.c:line when a crash was witnessed (crash route only)
    site_matched: Optional[bool] = None  # did the crash site match the candidate's prediction?
    detail: str = ""


class ConfirmationDispatcher:
    """Orchestrator-side confirmation. Runs the scenario and judges the RIC's own output."""

    def __init__(self, source_dir: str = "/home/jacob/src/flexric",
                 model: str = "claude-opus-4-5-20251101", wsl_distro: str = "Ubuntu-22.04",
                 mino_victim_dur: int = 20) -> None:
        self.source_dir = source_dir
        self.model = model
        self.wsl_distro = wsl_distro
        self.mino_victim_dur = mino_victim_dur
        self._mino_cache: Optional[dict] = None  # the MINO harness is the shared 37233 scenario

    def route(self, candidate: Candidate) -> str:
        ek = engine_key(candidate.pattern_id)
        if ek in _MINO_ENGINES:
            return "mino"
        if ek in _MEASUREMENT_ENGINES:
            return "measurement"
        return "crash"

    def confirm(self, candidate: Candidate) -> ConfirmationVerdict:
        r = self.route(candidate)
        if r == "mino":
            return self._confirm_mino(candidate)
        if r == "measurement":
            return self._confirm_measurement(candidate)
        return self._confirm_crash(candidate)

    # ---- scenario helpers -------------------------------------------------------------
    def _run_starter(self, candidate: Candidate):
        """Build + run the candidate's known-compiling starter PoC against a fresh RIC."""
        from ..testbed.runner import TestbedRunner
        cand_dict = {"candidate_id": candidate.candidate_id, "pattern_id": candidate.pattern_id,
                     "verdict_type": getattr(candidate, "verdict_type", "") or "",
                     "description": candidate.description}
        starter, _pname, need_agent, needs_asn = get_poc_for_candidate(cand_dict)
        runner = TestbedRunner()
        res = runner.execute_poc_full(starter, poc_name=f"{candidate.candidate_id}_confirm",
                                      need_agent=need_agent, needs_asn=needs_asn)
        return res

    # ---- Layer 1/2: crash -------------------------------------------------------------
    def _confirm_crash(self, candidate: Candidate) -> ConfirmationVerdict:
        from .crash_detector import CrashDetector
        from ..agents.oracle import LogJudge
        res = self._run_starter(candidate)
        ric_log = res.ric_stdout or ""
        det = CrashDetector()
        crashed = det.check_exit_code(res.ric_exit_code).crashed if res.ric_exit_code is not None else False
        crashed = crashed or det.check_logs(ric_log).crashed
        site = _crash_site_from_log(ric_log)
        if crashed and site:
            pred = _predicted_sites(candidate)
            if pred:
                matched = site in pred or site.split(":")[0] in pred
                confirmed = matched
                detail = ("crash site matches the candidate's predicted site" if matched
                          else "crash at a site the candidate did not predict (incidental)")
            else:
                # No predicted site to filter against: a real RIC abort still confirms a
                # crash-class bug; crash-site matching (the incidental-crash filter) is skipped.
                matched = None
                confirmed = True
                detail = "RIC aborted (no predicted site supplied; crash-site matching skipped)"
            return ConfirmationVerdict(
                confirmed=bool(confirmed), layer=1, oracle="CrashDetector", signal_type="crash",
                evidence=f"RIC aborted at {site}", crash_site=site, site_matched=matched,
                detail=detail)
        # Layer 2 — single-turn LogJudge over the RIC's own log (must quote a line).
        v = LogJudge(model=self.model).judge(candidate_description=candidate.description, logs=ric_log)
        return ConfirmationVerdict(
            confirmed=bool(v.confirmed), layer=2 if v.confirmed else 0,
            oracle="LogJudge" if v.confirmed else "none", signal_type=v.signal_type,
            evidence=v.evidence, detail=v.reasoning)

    # ---- Layer 3: measurement ---------------------------------------------------------
    def _confirm_measurement(self, candidate: Candidate) -> ConfirmationVerdict:
        from .measurement_oracle import MeasurementOracle
        res = self._run_starter(candidate)
        ek = engine_key(candidate.pattern_id)
        ric_alive = res.ric_exit_code in (None, 0)
        v = MeasurementOracle().judge(pattern_id=ek, poc_stdout=(res.poc_stdout or ""), ric_alive=ric_alive)
        return ConfirmationVerdict(
            confirmed=bool(v.confirmed), layer=3 if v.confirmed else 0,
            oracle="MeasurementOracle" if v.confirmed else "none",
            signal_type=v.signal_type, evidence=v.evidence, detail=v.evidence)

    # ---- Layer 4: MINO ----------------------------------------------------------------
    def _confirm_mino(self, candidate: Candidate) -> ConfirmationVerdict:
        """Differential dual-xApp non-interference. Uses the 37233 harness (run_mino): the
        authorization class is confirmed by the victim stream's collapse, RIC alive.
        NOTE: this harness is the known 37233 scenario; a per-candidate authz-harness
        generator is Remaining Work (Challenge 2)."""
        from ..run_mino import run as run_mino
        if self._mino_cache is None:  # same 37233 dual-xApp scenario for every authz candidate
            self._mino_cache = run_mino(self.mino_victim_dur, self.wsl_distro)
        r = self._mino_cache
        v = r.get("verdict", {})
        confirmed = bool(v.get("confirmed"))
        ev = (f"victim indication rate {v.get('victim_rate_control')} -> {v.get('victim_rate_attack')} ind/s "
              f"({round((v.get('drop_ratio') or 0)*100)}% lost), RIC alive={r.get('ric_alive')}")
        return ConfirmationVerdict(
            confirmed=confirmed, layer=4 if confirmed else 0,
            oracle="MINO" if confirmed else "none",
            signal_type="non_interference" if confirmed else "none",
            evidence=ev, detail=v.get("reasoning", ""))
