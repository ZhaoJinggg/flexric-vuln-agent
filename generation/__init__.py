"""agent_pipeline.generation — Component B scaffolding (autonomous scenario generation).

Software framework ONLY (design B §4/§5/§6/§10): the data structures, the pluggable
generator/runner/predicate interfaces, and the propose->run->reached?->refine controller.
Ships with Mock/stub implementations so the control loop runs end-to-end with no live
target and no attack payload. A real generator/runner plugs in by subclassing the
abstract bases; the existing confirmation dispatcher stays the final judge.
"""

from .scenario_spec import (
    PLACEHOLDER,
    Actor,
    ActorRole,
    PrimitiveCall,
    PrimitiveKind,
    ScenarioSpec,
    ScenarioTarget,
)
from .scenario_generator import LLMScenarioGenerator, MockScenarioGenerator, ScenarioGenerator
from .scenario_runner import LiveScenarioRunner, MockScenarioRunner, ObservedSignal, ScenarioRunner
from .refine_loop import (
    ClassPredicateReachPredicate,
    CompositeReachPredicate,
    ConfirmationAuthority,
    CrashSiteReachPredicate,
    MockConfirmationAuthority,
    ReachPredicate,
    RefineLoop,
    RefineResult,
    StubVerdict,
)

__all__ = [
    # spec
    "PLACEHOLDER", "Actor", "ActorRole", "PrimitiveCall", "PrimitiveKind",
    "ScenarioSpec", "ScenarioTarget",
    # generator
    "ScenarioGenerator", "MockScenarioGenerator", "LLMScenarioGenerator",
    # runner
    "ScenarioRunner", "MockScenarioRunner", "LiveScenarioRunner", "ObservedSignal",
    # loop + predicates + authority
    "ReachPredicate", "CrashSiteReachPredicate", "ClassPredicateReachPredicate",
    "CompositeReachPredicate", "ConfirmationAuthority", "MockConfirmationAuthority",
    "StubVerdict", "RefineLoop", "RefineResult",
]
