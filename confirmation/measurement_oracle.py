"""Layer-3 confirmation: measurement-based oracle for non-crash protocol observations.

Parses structured @@-delimited markers from the PoC binary's captured stdout
to confirm target-side protocol behavior. The PoC reports what the TARGET
sent back (protocol responses); the oracle makes the confirmation decision.

This covers CVEs where the RIC stays alive and writes no distinguishing log
line, but the effect is observable through protocol responses:
  - CVE-2026-37234 (residual_state): xapp_id monotonically increased after
    abrupt disconnect, proving old state was not reclaimed.
  - CVE-2024-34034 (unbounded_allocation / DoS): N/N E42 connections accepted
    without rate limiting or connection cap.

Cost: $0 — no LLM calls, pure regex + arithmetic.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from .state_trace import StateTrace


@dataclass
class MeasurementVerdict:
    """A measurement-based adjudication over PoC-observed protocol behavior."""

    confirmed: bool
    signal_type: str = "none"  # "residual_state" | "dos" | "none"
    evidence: str = ""
    reasoning: str = ""
    measurements: dict = field(default_factory=dict)
    # Continuous "warmer/colder" distance derived from the RIC-side @@STATE@@
    # trace (Step-1 probes), when a RIC log is supplied. None = no probe trace.
    # For residual_state it is the residual-binding count (0 = clean, N = N
    # stale xApp bindings still held); for dos it is the accepted-connection
    # count observed RIC-side. The binary `confirmed` is unchanged by it.
    distance: Optional[float] = None


_STRATEGIES = {
    "residual_state": "_judge_residual_state",
    "unbounded_allocation": "_judge_dos_unbounded",
}


class MeasurementOracle:
    """Confirms non-crash CVEs from structured @@-markers in PoC stdout."""

    def judge(
        self, *, pattern_id: str, poc_stdout: str, ric_alive: bool,
        ric_log: str = "", _translate: bool = True
    ) -> MeasurementVerdict:
        if _translate:
            from ..testbed.poc_builder import engine_key
            pattern_id = engine_key(pattern_id)
        method_name = _STRATEGIES.get(pattern_id)
        if method_name is None:
            return MeasurementVerdict(False, "none", "", f"no strategy for {pattern_id}")
        verdict = getattr(self, method_name)(poc_stdout, ric_alive)
        if ric_log:
            self._attach_trace(verdict, ric_log)
        return verdict

    @staticmethod
    def _attach_trace(verdict: MeasurementVerdict, ric_log: str) -> None:
        """Attach the RIC-side @@STATE@@ trace + a continuous distance.

        Additive: never changes the binary `confirmed`; it only exposes HOW FAR
        the run is from the violation, so a refine loop has a gradient.
        """
        trace = StateTrace.parse(ric_log)
        if not trace.present:
            return
        verdict.measurements["state_trace"] = trace.summary()
        if verdict.signal_type == "residual_state" or not verdict.confirmed:
            # residual-entry distance: stale bindings the RIC never reclaimed
            verdict.distance = float(trace.residual_bindings())
        if verdict.signal_type == "dos":
            verdict.distance = float(trace.residual_bindings())

    def _judge_residual_state(
        self, poc_stdout: str, ric_alive: bool
    ) -> MeasurementVerdict:
        m1 = re.search(r"@@XAPP_ID_1=(-?\d+)@@", poc_stdout)
        m2 = re.search(r"@@XAPP_ID_2=(-?\d+)@@", poc_stdout)
        if not m1 or not m2:
            return MeasurementVerdict(
                False, "none", "",
                "missing @@XAPP_ID markers in PoC stdout",
            )
        xid1, xid2 = int(m1.group(1)), int(m2.group(1))
        measurements = {"xapp_id_1": xid1, "xapp_id_2": xid2, "ric_alive": ric_alive}

        if not ric_alive:
            return MeasurementVerdict(
                False, "none", "", "RIC crashed (not a state-change bug)",
                measurements=measurements,
            )
        if xid1 < 0 or xid2 < 0:
            return MeasurementVerdict(
                False, "none", "",
                f"invalid xapp_id values ({xid1}, {xid2})",
                measurements=measurements,
            )
        if xid2 <= xid1:
            return MeasurementVerdict(
                False, "none", "",
                f"xapp_id not incremented ({xid1} -> {xid2}); iApp may have cleaned up",
                measurements=measurements,
            )

        return MeasurementVerdict(
            confirmed=True,
            signal_type="residual_state",
            evidence=(
                f"E42 Setup Response xapp_id: session1={xid1}, session2={xid2} "
                f"(incremented without cleanup after abrupt disconnect). RIC alive."
            ),
            reasoning=(
                f"xapp_id monotonically increased {xid1} -> {xid2} across abrupt "
                f"disconnect; old state not reclaimed. RIC stayed alive."
            ),
            measurements=measurements,
        )

    def _judge_dos_unbounded(
        self, poc_stdout: str, ric_alive: bool
    ) -> MeasurementVerdict:
        m_conn = re.search(r"@@DOS_CONNECTED=(\d+)@@", poc_stdout)
        m_req = re.search(r"@@DOS_REQUESTED=(\d+)@@", poc_stdout)
        if not m_conn:
            return MeasurementVerdict(
                False, "none", "", "missing @@DOS_CONNECTED marker in PoC stdout",
            )
        connected = int(m_conn.group(1))
        requested = int(m_req.group(1)) if m_req else connected
        measurements = {
            "connected": connected, "requested": requested, "ric_alive": ric_alive,
        }

        if not ric_alive:
            return MeasurementVerdict(
                False, "none", "", "RIC crashed (not a DoS-via-exhaustion bug)",
                measurements=measurements,
            )
        if connected < 10:
            return MeasurementVerdict(
                False, "none", "",
                f"only {connected} connections accepted; too few to confirm",
                measurements=measurements,
            )
        ratio = connected / requested if requested > 0 else 0
        if ratio < 0.9:
            return MeasurementVerdict(
                False, "none", "",
                f"acceptance ratio {ratio:.1%} below 90% threshold",
                measurements=measurements,
            )

        return MeasurementVerdict(
            confirmed=True,
            signal_type="dos",
            evidence=(
                f"iApp accepted {connected}/{requested} E42 Setup connections "
                f"without rate limiting or connection cap. RIC stayed alive "
                f"(DoS via resource exhaustion)."
            ),
            reasoning=(
                f"{connected}/{requested} connections accepted ({ratio:.0%}), "
                f"no rate limit or cap enforced. RIC alive."
            ),
            measurements=measurements,
        )
