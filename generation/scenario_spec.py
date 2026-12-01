"""ScenarioSpec — the composable scenario data structure (design B §4).

This is *plain data only*: a parameterized description of which actors take part, how
they are set up, and the ordered sequence under test, plus the target that defines what
"reached" means for a candidate. It is the INPUT the orchestrator-side confirmation
dispatcher consumes instead of a hand-written harness.

SAFETY / SCOPE (scaffolding build, 2026-12-01):
    This module carries NO concrete attack content. Every primitive parameter is an
    abstract placeholder (see ``PLACEHOLDER``). The action space is a fixed, bounded
    library of protocol-structure names (Setup / Subscription / Indication / Control)
    and lifecycle verbs — never message bytes, forged values, or exploit payloads. A
    real generator fills real values later, gated behind Defense Access (design §9/§11).
    Nothing here is executable against a live target.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

# Sentinel used wherever a real generator would place a concrete value. Keeping this
# explicit makes it obvious in any dump that the scaffolding holds no real payload.
PLACEHOLDER = "<PLACEHOLDER>"


class ActorRole(str, Enum):
    """Role an xApp plays in a scenario (design §4: start/connect xApp -> role)."""

    VICTIM = "victim"
    ATTACKER = "attacker"
    OBSERVER = "observer"


class PrimitiveKind(str, Enum):
    """The fixed B-primitive library (design §4 table). Each is a parameterized action
    against the local testbed; the parameters here are abstract placeholders only."""

    START_XAPP = "start_xapp"              # role (victim/attacker), lifetime
    REGISTER_E2_NODE = "register_e2_node"  # func_id / RAN function, node identity
    SEND_E2_MESSAGE = "send_e2_message"    # type (Setup/Subscription/Indication/Control)
    SET_IDENTIFIER = "set_identifier"      # RIC request id, xApp id (incl. reused/forged)
    LIFECYCLE_EVENT = "lifecycle_event"    # disconnect, reconnect, abrupt-close
    OBSERVE = "observe"                    # query RIC liveness / indication stream / state


@dataclass
class Actor:
    """One xApp participant in the scenario (design §4: actors)."""

    role: str = ActorRole.ATTACKER.value
    actor_id: str = ""
    lifetime: str = "persistent"  # abstract: "persistent" | "transient" | "abrupt"


@dataclass
class PrimitiveCall:
    """One parameterized B-primitive call (design §4).

    ``params`` holds ABSTRACT parameters only (placeholders / protocol-structure names),
    never concrete message content. The real scenario runner resolves these into testbed
    actions behind the existing ``TestbedRunner`` — that resolution is out of scope here.
    """

    kind: str  # a PrimitiveKind value
    actor_id: str = ""
    params: dict[str, Any] = field(default_factory=dict)
    note: str = ""


@dataclass
class ScenarioTarget:
    """What "reached" means for this candidate (design §4 target, §5 predicate).

    Either a predicted crash site (crash classes, graded by site-matching) or a
    per-class measurable predicate (silent classes: authorization / resource /
    residual-state).
    """

    predicted_site: str = ""                       # e.g. "plugin_ric.c:204"
    predicted_sites: list[str] = field(default_factory=list)
    class_predicate: str = ""                       # e.g. "victim_indication_rate_drop"
    predicate_params: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScenarioSpec:
    """The fill-in-the-blanks scenario the generator produces for one Candidate (§4).

    ``setup`` establishes registration / identifiers; ``trigger`` is the ordered
    message/lifecycle sequence under test; ``target`` is the reach objective. ``revision``
    and ``history`` track the refine loop (§6) so each attempt is attributable.
    """

    candidate_id: str
    pattern_id: str = ""
    engine: str = ""
    actors: list[Actor] = field(default_factory=list)
    setup: list[PrimitiveCall] = field(default_factory=list)
    trigger: list[PrimitiveCall] = field(default_factory=list)
    target: ScenarioTarget = field(default_factory=ScenarioTarget)
    revision: int = 0
    history: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serializable view (for logging / the honest ledger)."""
        return asdict(self)

    def summary(self) -> str:
        """One-line human-readable summary for the refine-loop trace."""
        tgt = self.target.predicted_site or self.target.class_predicate or "<unset>"
        return (
            f"ScenarioSpec(cand={self.candidate_id}, engine={self.engine or '-'}, "
            f"rev={self.revision}, actors={len(self.actors)}, "
            f"setup={len(self.setup)}, trigger={len(self.trigger)}, target={tgt})"
        )
