"""ScenarioSpec — the composable scenario data structure (design B §4).

This is *plain data only*: a parameterized description of which actors take part, how
they are set up, and the ordered sequence under test, plus the target that defines what
"reached" means for a candidate. It is the INPUT the orchestrator-side confirmation
dispatcher consumes instead of a hand-written harness.

The spec carries parameterized primitives (protocol-structure names, numeric knobs)
    and, in full-generation mode, LLM-authored C attack code attached to trigger params
    (``c_attack_function`` / ``c_attack_call`` / ``c_full_source``). The runner compiles
    these into executable PoCs against the local testbed.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

# Sentinel used by the mock generator in place of concrete values.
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

    ``params`` holds protocol-level parameters (message type, field values, numeric knobs)
    and, in full-generation mode, LLM-authored C code (``c_attack_function``,
    ``c_attack_call``, or ``c_full_source``). The runner resolves these into testbed
    actions via ``TestbedRunner``.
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
    route: str = ""                                 # optional confirm-route override:
    #   "crash" | "measurement" | "mino". Empty = route by the candidate's engine class
    #   (the default). Set it when a candidate manifests off its engine's default route —
    #   e.g. a PC1/PD3 candidate (measurement engines) that actually CRASHES at a site, so
    #   it must be judged by crash-site matching, not the MeasurementOracle.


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

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ScenarioSpec":
        """Reconstruct a ScenarioSpec from its ``to_dict`` form (or a hand-authored JSON).

        This is the deserialization seam the no-API ``FileScenarioGenerator`` uses: a
        subagent authors the spec as JSON (its ``propose``/``refine`` output, design §6),
        and this turns it back into the typed structure the runner consumes. Unknown keys
        are ignored and missing keys fall back to defaults, so a terse hand-written spec
        (just ``candidate_id`` + ``engine`` + ``trigger``) still loads.
        """
        if not isinstance(d, dict):
            raise TypeError(f"ScenarioSpec.from_dict expects a dict, got {type(d).__name__}")
        tgt = d.get("target") or {}
        return cls(
            candidate_id=d.get("candidate_id", ""),
            pattern_id=d.get("pattern_id", ""),
            engine=d.get("engine", ""),
            actors=[Actor(**{k: a[k] for k in ("role", "actor_id", "lifetime") if k in a})
                    for a in (d.get("actors") or []) if isinstance(a, dict)],
            setup=[PrimitiveCall(**{k: s[k] for k in ("kind", "actor_id", "params", "note")
                                    if k in s})
                   for s in (d.get("setup") or []) if isinstance(s, dict)],
            trigger=[PrimitiveCall(**{k: s[k] for k in ("kind", "actor_id", "params", "note")
                                      if k in s})
                     for s in (d.get("trigger") or []) if isinstance(s, dict)],
            target=ScenarioTarget(**{k: tgt[k] for k in (
                "predicted_site", "predicted_sites", "class_predicate", "predicate_params",
                "route")
                if k in tgt}),
            revision=int(d.get("revision", 0) or 0),
            history=list(d.get("history") or []),
        )

    def summary(self) -> str:
        """One-line human-readable summary for the refine-loop trace."""
        tgt = self.target.predicted_site or self.target.class_predicate or "<unset>"
        return (
            f"ScenarioSpec(cand={self.candidate_id}, engine={self.engine or '-'}, "
            f"rev={self.revision}, actors={len(self.actors)}, "
            f"setup={len(self.setup)}, trigger={len(self.trigger)}, target={tgt})"
        )
