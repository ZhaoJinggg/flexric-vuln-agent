"""MINO -- Multi-tenant Non-interference state Oracle.

A state-change confirmation oracle for the Near-RT RIC, the analogue of the crash
detector / LogJudge but for cross-principal effects that leave the RIC alive and
produce no distinguishing log line (e.g. CVE-2026-37233, where the subscription-delete
path logs only the subscription id, not the initiator).

Principle (non-interference): one xApp's operation must not change another xApp's
observable results. The oracle reads the VICTIM's real observable stream -- its
E2SM-KPM indication rate -- never a test program's own stdout. It confirms interference
only by a DIFFERENTIAL witness:

  * control run (no attacker operation): the victim's indication rate must be steady,
  * attack run (attacker operation present): the victim's rate must collapse,
  * the RIC must stay alive in both (otherwise it is a crash, not a state change).

A drop seen only in the attack run, with a healthy control, attributes the effect to the
attacker's operation rather than to noise. This confirms a flaw already known to exist
(InvaRAN reports cross-application deletion); the contribution is execution-level,
log-free confirmation on the FlexRIC RIC, a stated literature gap -- not a novelty claim
over non-interference itself.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from .state_trace import StateTrace

# Lines the KPM monitor xApp prints per received indication (its observable stream).
INDICATION_MARKERS = re.compile(r"RRU\.Prb|UE ID|amf_ue_ngap_id|gnb_cu_ue", re.IGNORECASE)


def count_indications(victim_log: str) -> int:
    """Count the victim xApp's received-indication lines in its captured output."""
    return sum(1 for line in victim_log.splitlines() if INDICATION_MARKERS.search(line))


@dataclass
class InterferenceVerdict:
    """A differential non-interference adjudication over the victim's stream."""

    confirmed: bool
    victim_rate_control: float  # indications/sec, benign control run
    victim_rate_attack: float   # indications/sec, attacker-operation run
    drop_ratio: float           # 1 - attack/control (0..1); fraction of stream lost
    ric_alive: bool
    reasoning: str
    # Continuous distance to the confirmation threshold: drop_threshold - drop.
    # <= 0 means the drop already clears the bar (gradient for a refine loop:
    # the smaller this gets, the closer the staged attack is to confirmation).
    distance_to_threshold: float = 0.0
    # Optional RIC-side corroboration from the @@STATE@@ trace (Step-1 probes):
    # the victim's forwarded-indication count measured inside the RIC, and any
    # cross-principal (ownership-violating) delete localised on the RIC side.
    ric_side_victim_indications: Optional[int] = None
    ownership_violations: list = field(default_factory=list)


class NonInterferenceOracle:
    """Confirms a cross-principal state effect from the victim's indication rate.

    Parameters
    ----------
    drop_threshold : the victim stream must lose at least this fraction under the
        attacker's operation to count as interference (default 0.8).
    min_control_rate : the control run must sustain at least this indication rate
        (ind/sec) for the comparison to be meaningful; below it, the baseline is too
        weak to attribute anything (default 0.5).
    """

    def __init__(self, drop_threshold: float = 0.8, min_control_rate: float = 0.5) -> None:
        self.drop_threshold = drop_threshold
        self.min_control_rate = min_control_rate

    def judge(
        self,
        *,
        control_indications: int,
        control_window_s: float,
        attack_indications: int,
        attack_window_s: float,
        ric_alive: bool,
        ric_log: str = "",
        victim_xapp_id: Optional[int] = None,
    ) -> InterferenceVerdict:
        r_ctrl = control_indications / control_window_s if control_window_s > 0 else 0.0
        r_atk = attack_indications / attack_window_s if attack_window_s > 0 else 0.0
        drop = (1.0 - r_atk / r_ctrl) if r_ctrl > 0 else 0.0

        if not ric_alive:
            reason = "RIC did not stay alive -> this is a crash, not a state change (out of scope for MINO)"
            confirmed = False
        elif r_ctrl < self.min_control_rate:
            reason = (
                f"control baseline too weak ({r_ctrl:.2f} ind/s < {self.min_control_rate}); "
                "cannot attribute any drop"
            )
            confirmed = False
        elif drop >= self.drop_threshold:
            reason = (
                f"victim stream collapsed under the attacker's operation "
                f"({r_ctrl:.2f} -> {r_atk:.2f} ind/s, {drop*100:.0f}% lost) while the control "
                f"stayed steady and the RIC remained alive -> cross-principal interference confirmed"
            )
            confirmed = True
        else:
            reason = (
                f"no interference: victim rate held ({r_ctrl:.2f} -> {r_atk:.2f} ind/s, "
                f"only {drop*100:.0f}% change, below the {self.drop_threshold*100:.0f}% threshold)"
            )
            confirmed = False

        # RIC-side corroboration from the @@STATE@@ probe trace, if supplied.
        ric_side_victim_ind: Optional[int] = None
        viols: list = []
        if ric_log:
            trace = StateTrace.parse(ric_log)
            if trace.present:
                if victim_xapp_id is not None:
                    ric_side_victim_ind = trace.indications_to(victim_xapp_id)
                viols = [
                    {"requester_xapp": v.requester_xapp,
                     "target_ric_req": v.target_ric_req,
                     "owner_xapp": v.owner_xapp}
                    for v in trace.ownership_violations()
                ]

        return InterferenceVerdict(
            confirmed=confirmed,
            victim_rate_control=round(r_ctrl, 3),
            victim_rate_attack=round(r_atk, 3),
            drop_ratio=round(drop, 3),
            ric_alive=ric_alive,
            reasoning=reason,
            distance_to_threshold=round(self.drop_threshold - drop, 3),
            ric_side_victim_indications=ric_side_victim_ind,
            ownership_violations=viols,
        )
