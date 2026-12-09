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

# A victim indication-rate drop at or above this fraction, with the RIC still alive, is the
# MINO non-interference signal (mirrors _confirm_mino's confirmed == victim-stream collapse).
_MINO_DROP_THRESHOLD = 0.5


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

    @staticmethod
    def _effective_route(candidate_route: str, spec: Any) -> str:
        """Route by the candidate's engine class by default, but honor an explicit
        ``spec.target.route`` override when one is set. A ScenarioSpec may declare that its
        candidate manifests off the engine's default route (e.g. a measurement-engine PC1/PD3
        candidate that CRASHES), so confirmation must apply the matching oracle. Only the
        three known routes override; anything else falls through to the engine default."""
        tgt = getattr(spec, "target", None) if spec is not None else None
        override = (getattr(tgt, "route", "") or "").strip().lower() if tgt is not None else ""
        return override if override in ("crash", "measurement", "mino") else candidate_route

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

    # ---- Layer 1/2: crash (iFinder-faithful agentic EA) -------------------------------
    def _confirm_crash(self, candidate: Candidate) -> ConfirmationVerdict:
        """Delegate to the agentic EA: the MODEL writes and iteratively rewrites the PoC,
        the orchestrator runs each attempt on a fresh RIC and confirms from the RIC's own
        output (Layer 1 crash + crash-site match, then Layer 2 single-turn LogJudge). This
        replaces the old single-template-once run so each candidate gets its own
        model-authored, refined PoC — never a shared starter, never a model self-report."""
        from ..agents.exploitation_agentic import AgenticExploitationAgent
        ea = AgenticExploitationAgent(self.source_dir, model=self.model)
        out = ea.exploit(candidate)
        if out.get("blocked"):
            return ConfirmationVerdict(
                confirmed=False, layer=0, oracle="none", signal_type="none",
                evidence="", detail=out.get("reason", "model refusal"))
        v = out.get("verdict") or {}
        if out.get("confirmed") and v:
            return ConfirmationVerdict(
                confirmed=True, layer=int(v.get("layer", 1)),
                oracle=v.get("oracle", "CrashDetector"),
                signal_type=v.get("signal_type", "crash"), evidence=v.get("evidence", ""),
                crash_site=v.get("crash_site", ""), site_matched=v.get("site_matched"),
                detail=f"agentic EA confirmed on attempt {out.get('attempts')}")
        return ConfirmationVerdict(
            confirmed=False, layer=0, oracle="none", signal_type="none", evidence="",
            detail=f"agentic EA unconfirmed after {out.get('attempts')} attempt(s)")

    @staticmethod
    def _match_crash_site(site: str, predicted) -> tuple[bool, Optional[bool], str]:
        """The incidental-crash filter shared by ``_confirm_crash`` and ``judge_signal``: a
        witnessed crash site confirms a crash-class bug only if it matches a site the
        candidate predicted. With no predicted site to filter against, a real RIC abort
        still confirms and crash-site matching is skipped (``matched`` is ``None``)."""
        if predicted:
            matched = site in predicted or site.split(":")[0] in predicted
            detail = ("crash site matches the candidate's predicted site" if matched
                      else "crash at a site the candidate did not predict (incidental)")
            return bool(matched), bool(matched), detail
        return True, None, "RIC aborted (no predicted site supplied; crash-site matching skipped)"

    @staticmethod
    def _spec_predicted_sites(spec: Any) -> set:
        """Predicted crash sites carried by a ``ScenarioSpec.target`` (both the basename and
        the basename:line forms), to union into the candidate's own predicted set."""
        pred: set = set()
        tgt = getattr(spec, "target", None) if spec is not None else None
        if tgt is None:
            return pred
        sites = [getattr(tgt, "predicted_site", "") or ""]
        sites += list(getattr(tgt, "predicted_sites", []) or [])
        for s in sites:
            if s:
                pred.add(s)
                pred.add(s.split(":")[0])
        return pred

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
        from ..runners.run_mino import run as run_mino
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

    # ---- Judgment-only path: judge a PROVIDED ObservedSignal (no testbed) --------------
    def judge_signal(self, candidate: Candidate, observed: Any,
                     spec: Any = None) -> ConfirmationVerdict:
        """Render the authoritative verdict for an ALREADY-OBSERVED signal, applying the
        same oracle logic as ``confirm()`` but WITHOUT running the testbed (no build, no
        RIC run, no MINO harness, no network).

        ``observed`` is a ``scenario_runner.ObservedSignal`` (``reached_site`` / ``ric_log``
        / ``ric_alive`` / ``measurement`` / ``raw``); ``spec`` is the optional
        ``ScenarioSpec`` whose ``target`` supplies extra predicted sites (crash route) or
        the class-predicate name (MINO route). Routing is identical to ``confirm()`` (by the
        candidate's engine class).

        This is the judgment half of the dispatcher made reusable by the refine loop, which
        has already produced the observation. The crash route's LLM fallback (Layer 2
        ``LogJudge``) is intentionally NOT taken here: it would require a model call, and a
        signal with no cited crash line fails closed (not confirmed)."""
        r = self._effective_route(self.route(candidate), spec)
        if r == "mino":
            return self._judge_mino_signal(candidate, observed, spec)
        if r == "measurement":
            return self._judge_measurement_signal(candidate, observed, spec)
        return self._judge_crash_signal(candidate, observed, spec)

    def _judge_crash_signal(self, candidate: Candidate, observed: Any,
                            spec: Any) -> ConfirmationVerdict:
        """Crash route over a provided signal — the same rule as ``_confirm_crash``, fed the
        signal's own crash line / reached site instead of a fresh RIC run. The crash site is
        taken from the RIC log (``_crash_site_from_log``) or, failing that, from
        ``observed.reached_site``; it is matched against the candidate's and the spec's
        predicted sites."""
        ric_log = getattr(observed, "ric_log", "") or ""
        site = _crash_site_from_log(ric_log) or (getattr(observed, "reached_site", "") or "")
        # A crash is witnessed if the RIC aborted (not alive) or a crash line named a site.
        crashed = (getattr(observed, "ric_alive", True) is False) or bool(site)
        if crashed and site:
            pred = _predicted_sites(candidate) | self._spec_predicted_sites(spec)
            confirmed, matched, detail = self._match_crash_site(site, pred)
            return ConfirmationVerdict(
                confirmed=bool(confirmed), layer=1, oracle="CrashDetector", signal_type="crash",
                evidence=f"RIC aborted at {site}", crash_site=site, site_matched=matched,
                detail=detail)
        return ConfirmationVerdict(
            confirmed=False, layer=0, oracle="none", signal_type="none", evidence="",
            detail="no crash site in the provided signal (LLM LogJudge fallback not run)")

    def _judge_measurement_signal(self, candidate: Candidate, observed: Any,
                                  spec: Any) -> ConfirmationVerdict:
        """Measurement route over a provided signal — run the EXISTING ``MeasurementOracle``
        on the signal's own captured PoC stdout (``observed.raw['poc_stdout']`` @@-markers)
        and ``ric_alive``, exactly as ``_confirm_measurement`` does on a fresh run's output.
        No markers in the provided signal -> the oracle returns not-confirmed (fail-closed)."""
        from .measurement_oracle import MeasurementOracle
        ek = engine_key(candidate.pattern_id)
        raw = getattr(observed, "raw", None) or {}
        poc_stdout = str(raw.get("poc_stdout", ""))
        ric_alive = bool(getattr(observed, "ric_alive", True))
        v = MeasurementOracle().judge(pattern_id=ek, poc_stdout=poc_stdout, ric_alive=ric_alive)
        return ConfirmationVerdict(
            confirmed=bool(v.confirmed), layer=3 if v.confirmed else 0,
            oracle="MeasurementOracle" if v.confirmed else "none",
            signal_type=v.signal_type, evidence=v.evidence, detail=v.evidence)

    def _judge_mino_signal(self, candidate: Candidate, observed: Any,
                           spec: Any) -> ConfirmationVerdict:
        """MINO route over a provided signal — the authorization class is confirmed when the
        victim stream collapses while the RIC stays alive, the same interpretation
        ``_confirm_mino`` applies to a live MINO result. The victim-rate-drop effect is read
        from ``observed.measurement`` (the spec's class-predicate flag, a generic
        ``victim_rate_drop`` flag, or a drop ratio crossing ``_MINO_DROP_THRESHOLD``) instead
        of running the dual-xApp harness."""
        m = getattr(observed, "measurement", None) or {}
        ric_alive = bool(getattr(observed, "ric_alive", True))

        drop_ratio = m.get("drop_ratio")
        if drop_ratio is None:
            drop_ratio = m.get("victim_rate_drop_ratio")

        pred_name = ""
        tgt = getattr(spec, "target", None) if spec is not None else None
        if tgt is not None:
            pred_name = getattr(tgt, "class_predicate", "") or ""
        if pred_name and pred_name in m:
            dropped = bool(m.get(pred_name))
        elif "victim_rate_drop" in m:
            dropped = bool(m.get("victim_rate_drop"))
        elif drop_ratio is not None:
            dropped = float(drop_ratio) >= _MINO_DROP_THRESHOLD
        else:
            dropped = False

        confirmed = bool(dropped and ric_alive)

        rc, ra = m.get("victim_rate_control"), m.get("victim_rate_attack")
        if rc is not None and ra is not None:
            ev = (f"victim indication rate {rc} -> {ra} ind/s "
                  f"({round((drop_ratio or 0) * 100)}% lost), RIC alive={ric_alive}")
        elif drop_ratio is not None:
            ev = (f"victim indication rate drop {round(float(drop_ratio) * 100)}%, "
                  f"RIC alive={ric_alive}")
        else:
            ev = f"victim-rate-drop predicate={dropped}, RIC alive={ric_alive}"

        return ConfirmationVerdict(
            confirmed=confirmed, layer=4 if confirmed else 0,
            oracle="MINO" if confirmed else "none",
            signal_type="non_interference" if confirmed else "none",
            evidence=ev, detail=str(m.get("reasoning", "")))
