"""ScenarioGenerator — the model-facing seam that fills a ScenarioSpec (design B §4, §10).

Design principle (§2): *generation = model; confirmation = orchestrator.* The generator
PROPOSES and REFINES scenarios (including C attack code for structural PoC variation);
it never judges a verdict — confirmation is always the orchestrator's job.

This module ships:
  * ``ScenarioGenerator`` — the abstract interface a real (LLM-backed) generator implements.
  * ``MockScenarioGenerator`` — a deterministic, offline stub that fills the spec from the
    candidate's engine class + predicted site using PLACEHOLDER parameters only. It makes
    the control loop runnable end-to-end with no model call and no real payload.

The REAL generator plugs in by subclassing ``ScenarioGenerator`` and implementing
``propose`` / ``refine`` with model calls (the iFinder ``MultiTurnSession`` analog, §6).
Nothing else in the framework changes.
"""

from __future__ import annotations

import json
import os
import re
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any

from .scenario_spec import (
    PLACEHOLDER,
    Actor,
    ActorRole,
    PrimitiveCall,
    PrimitiveKind,
    ScenarioSpec,
    ScenarioTarget,
)

if TYPE_CHECKING:  # avoid importing the heavy agent stack (anthropic) at module load
    from ..agents.base import Candidate
    from .scenario_runner import ObservedSignal

_SITE_RE = re.compile(r"([A-Za-z0-9_./\-]+\.c):(\d+)")

# Local copy of the pattern -> engine map (testbed.poc_builder.ENGINE_MAP). Duplicated
# here so the generation package imports cleanly without pulling the PoC-builder module;
# ``_engine_key`` falls back to the live map at runtime if it is importable.
_ENGINE_MAP = {
    "PA2": "absent_field",
    "PB2": "duplicate_e2_node",
    "PB3": "unchecked_reference",
    "PC1": "unbounded_allocation",
    "PD1": "missing_identity_validation",
    "PD2": "missing_ownership_check",
    "PD3": "residual_state",
    "PA1": "",
    "PB1": "",
}

# Engine classes that are "silent" (no crash, no distinguishing log) and are graded by a
# per-class measurable predicate instead of crash-site matching (design §5, §7).
_MINO_ENGINES = {"missing_identity_validation", "missing_ownership_check"}
_MEASUREMENT_ENGINES = {"unbounded_allocation", "residual_state"}

# Abstract class predicate names (design §5) — these are objective labels, not payloads.
_CLASS_PREDICATE = {
    "missing_identity_validation": "victim_indication_rate_drop",
    "missing_ownership_check": "victim_indication_rate_drop",
    "unbounded_allocation": "allocation_count_exceeds_cap",
    "residual_state": "identifier_advances_without_cleanup",
}


def _engine_key(pattern_id: str) -> str:
    """Translate a pattern id to its engine key, preferring the live poc_builder map."""
    try:  # reuse the canonical map when the module is importable
        from ..testbed.poc_builder import engine_key as _live

        return _live(pattern_id)
    except Exception:  # noqa: BLE001 — scaffolding must import without the testbed stack
        return _ENGINE_MAP.get(pattern_id, pattern_id)


def _predicted_sites_for(candidate: "Candidate") -> list[str]:
    """Derive the candidate's predicted site(s): the file basename (+line) and any
    ``file.c:line`` named in the description. Mirrors ``_predicted_sites`` in the
    exploitation agent without importing it (keeps this package anthropic-free)."""
    sites: list[str] = []
    base = os.path.basename(candidate.file_path) if candidate.file_path else ""
    if base and candidate.line_number:
        sites.append(f"{base}:{candidate.line_number}")
    for m in _SITE_RE.finditer(candidate.description or ""):
        site = f"{os.path.basename(m.group(1))}:{m.group(2)}"
        if site not in sites:
            sites.append(site)
    if not sites and base:
        sites.append(base)  # file-level fallback
    return sites


class ScenarioGenerator(ABC):
    """Abstract generator (design §10). A real implementation is LLM-backed."""

    @abstractmethod
    def propose(self, candidate: "Candidate") -> ScenarioSpec:
        """First-guess scenario from the candidate's class + description (§6)."""

    @abstractmethod
    def refine(self, spec: ScenarioSpec, observed: "ObservedSignal") -> ScenarioSpec:
        """Return a revised spec given the last observed signal (§6: change a field /
        add an actor / reorder). Must be a NEW/updated spec, not a verdict."""


class MockScenarioGenerator(ScenarioGenerator):
    """Deterministic, offline stub (no model, no payload).

    ``propose`` fills the spec from the engine class: silent (authz/resource/residual)
    classes get a victim+attacker pair and a class predicate; crash classes get a single
    attacker aimed at the predicted site. ``refine`` deterministically perturbs one knob
    per revision (reorder trigger, then add an observer, then widen the identifier reuse),
    recording each change in ``history`` — enough to exercise the loop, never a real
    exploit. All message/identifier parameters are ``PLACEHOLDER``.
    """

    def propose(self, candidate: "Candidate") -> ScenarioSpec:
        engine = _engine_key(candidate.pattern_id)
        sites = _predicted_sites_for(candidate)
        silent = engine in _MINO_ENGINES or engine in _MEASUREMENT_ENGINES

        actors: list[Actor] = []
        if engine in _MINO_ENGINES:
            actors = [
                Actor(role=ActorRole.VICTIM.value, actor_id="victim_xapp", lifetime="persistent"),
                Actor(role=ActorRole.ATTACKER.value, actor_id="attacker_xapp", lifetime="transient"),
                Actor(role=ActorRole.OBSERVER.value, actor_id="observer", lifetime="persistent"),
            ]
        else:
            actors = [
                Actor(role=ActorRole.ATTACKER.value, actor_id="attacker_xapp", lifetime="transient"),
                Actor(role=ActorRole.OBSERVER.value, actor_id="observer", lifetime="persistent"),
            ]

        setup: list[PrimitiveCall] = []
        for a in actors:
            setup.append(PrimitiveCall(
                kind=PrimitiveKind.START_XAPP.value, actor_id=a.actor_id,
                params={"role": a.role, "lifetime": a.lifetime}, note="connect xApp"))
        setup.append(PrimitiveCall(
            kind=PrimitiveKind.REGISTER_E2_NODE.value, actor_id="attacker_xapp",
            params={"func_id": PLACEHOLDER, "node_identity": PLACEHOLDER},
            note="register an E2 node / RAN function"))
        setup.append(PrimitiveCall(
            kind=PrimitiveKind.SET_IDENTIFIER.value, actor_id="attacker_xapp",
            params={"ric_request_id": PLACEHOLDER, "xapp_id": PLACEHOLDER,
                    "reuse_of": PLACEHOLDER},  # abstract: "deliberately reused" placeholder
            note="set identifiers (placeholder values only)"))

        trigger: list[PrimitiveCall] = [
            PrimitiveCall(
                kind=PrimitiveKind.SEND_E2_MESSAGE.value, actor_id="attacker_xapp",
                params={"message_type": "SUBSCRIPTION", "fields": PLACEHOLDER},
                note="E2 message under test — structure only, no payload"),
            PrimitiveCall(
                kind=PrimitiveKind.OBSERVE.value, actor_id="observer",
                params={"observe": "ric_liveness_and_indication_stream"},
                note="read RIC state for the reach predicate"),
        ]

        target = ScenarioTarget(
            predicted_site=sites[0] if sites else "",
            predicted_sites=list(sites),
            class_predicate=_CLASS_PREDICATE.get(engine, "") if silent else "",
            predicate_params={"source": "design B §5 effect predicate"} if silent else {},
        )

        return ScenarioSpec(
            candidate_id=candidate.candidate_id, pattern_id=candidate.pattern_id,
            engine=engine, actors=actors, setup=setup, trigger=trigger, target=target,
            revision=0, history=["propose: initial template from engine class + site"],
        )

    def refine(self, spec: ScenarioSpec, observed: "ObservedSignal") -> ScenarioSpec:
        rev = spec.revision + 1
        # Deterministic perturbation schedule (one knob per revision). Each is an abstract
        # structural change, never a concrete payload edit.
        notes: list[str] = []
        new_trigger = list(spec.trigger)
        new_setup = list(spec.setup)
        new_actors = list(spec.actors)

        step = (rev - 1) % 3
        if step == 0:
            # reorder: move the OBSERVE to the front of trigger (observe-before-send)
            new_trigger.sort(key=lambda p: 0 if p.kind == PrimitiveKind.OBSERVE.value else 1)
            notes.append("refine: reorder trigger (observe-first)")
        elif step == 1:
            # add an actor: a second attacker xApp (abstract, placeholder identity)
            new_actors.append(Actor(
                role=ActorRole.ATTACKER.value,
                actor_id=f"attacker_xapp_{rev}", lifetime="transient"))
            new_setup.append(PrimitiveCall(
                kind=PrimitiveKind.START_XAPP.value, actor_id=f"attacker_xapp_{rev}",
                params={"role": ActorRole.ATTACKER.value, "lifetime": "transient"},
                note="added actor (refine)"))
            notes.append("refine: add a second attacker actor")
        else:
            # lifecycle event: insert a disconnect/reconnect before the send
            new_trigger.insert(0, PrimitiveCall(
                kind=PrimitiveKind.LIFECYCLE_EVENT.value, actor_id="attacker_xapp",
                params={"event": "disconnect_reconnect"},
                note="added lifecycle event (refine)"))
            notes.append("refine: insert disconnect/reconnect lifecycle event")

        obs_note = ""
        if observed is not None:
            seen = getattr(observed, "reached_site", "") or "(no site)"
            obs_note = f" [observed site={seen}]"

        return ScenarioSpec(
            candidate_id=spec.candidate_id, pattern_id=spec.pattern_id, engine=spec.engine,
            actors=new_actors, setup=new_setup, trigger=new_trigger, target=spec.target,
            revision=rev, history=list(spec.history) + [notes[0] + obs_note],
        )


_E42_ENGINES = _MINO_ENGINES | _MEASUREMENT_ENGINES
_TRIGGER_SYSTEM = """\
You are a scenario-parameter generator for a FlexRIC E2AP/E42 security testbed.
Given a vulnerability candidate, produce the TRIGGER sequence — the ordered message /
lifecycle steps that exercise the bug — as a JSON array.

Available primitive kinds for the trigger:
  SEND_E2_MESSAGE  — params: {message_type, fields}
                     message_type is one of: SETUP, SUBSCRIPTION, SUBSCRIPTION_RESPONSE,
                     SUBSCRIPTION_DELETE, INDICATION, CONTROL
                     fields is a dict of protocol-level parameter names to values.
  OBSERVE          — params: {observe: "ric_liveness_and_indication_stream"}
  LIFECYCLE_EVENT  — params: {event: "disconnect" | "reconnect" | "abrupt_close" | "disconnect_reconnect"}

Each item: {"kind": "<PrimitiveKind>", "actor_id": "<actor>", "params": {...}, "note": "<short>"}

Always end with an OBSERVE step.

CUSTOM C ATTACK CODE (recommended for reaching a specific crash site):
After the JSON array, include a C code block with markers to define the attack function
that will be injected into a skeleton (which handles SCTP connect + handshake).
Available in the skeleton: sctp_fd, my_xapp_id (E42 path), send_pdu(&pdu).
Format — after the JSON, write:

// ATTACK_FUNCTION
#include "SomeHeader.h"  (if needed)
static int attack(...) { ... }
// ATTACK_CALL
attack(my_xapp_id);

For unbounded_allocation / residual_state (which need a full main), use instead:
// FULL_SOURCE
<complete C program>

Output the JSON array first, then the C block. No other text."""

_REFINE_SYSTEM = """\
You are refining a FlexRIC testbed scenario that did NOT reach its target.

Given: the previous trigger sequence (JSON), the observed signal, and the target,
produce an UPDATED trigger sequence (JSON array, same schema) that is more likely to
reach the target. You may reorder steps, change message_type or fields, add lifecycle
events, add extra SEND steps, or rewrite the C attack code.

Always end with OBSERVE. After the JSON, you may include an updated C code block:
// ATTACK_FUNCTION
<C function(s)>
// ATTACK_CALL
<invocation statement>

Or for full-program engines: // FULL_SOURCE followed by the complete C program."""


class LLMScenarioGenerator(ScenarioGenerator):
    """LLM-backed generator (design B §6, §10). Calls the model to propose and refine
    ScenarioSpecs with real parameters for the live testbed. Falls back to Mock logic
    when the API is unavailable."""

    def __init__(self, model: str = "claude-opus-4-5") -> None:
        self.model = model
        self._mock = MockScenarioGenerator()
        self._last_error = ""  # last model-call failure, surfaced instead of hidden

    def propose(self, candidate: "Candidate") -> ScenarioSpec:
        engine = _engine_key(candidate.pattern_id)
        sites = _predicted_sites_for(candidate)
        silent = engine in _MINO_ENGINES or engine in _MEASUREMENT_ENGINES

        actors = self._build_actors(engine)
        setup = self._build_setup(actors, engine)
        target = self._build_target(engine, sites, silent)
        trigger = self._model_propose_trigger(candidate, engine, actors)

        return ScenarioSpec(
            candidate_id=candidate.candidate_id, pattern_id=candidate.pattern_id,
            engine=engine, actors=actors, setup=setup, trigger=trigger, target=target,
            revision=0,
            history=[f"propose: LLM-guided from {engine} class + candidate description"],
        )

    def refine(self, spec: ScenarioSpec, observed: "ObservedSignal") -> ScenarioSpec:
        rev = spec.revision + 1
        new_trigger = self._model_refine_trigger(spec, observed)
        obs_site = getattr(observed, "reached_site", "") or "(no site)"
        return ScenarioSpec(
            candidate_id=spec.candidate_id, pattern_id=spec.pattern_id, engine=spec.engine,
            actors=list(spec.actors), setup=list(spec.setup), trigger=new_trigger,
            target=spec.target, revision=rev,
            history=list(spec.history) + [
                f"refine(rev={rev}): LLM adjustment [observed={obs_site}]"],
        )

    @staticmethod
    def _build_actors(engine: str) -> list[Actor]:
        if engine in _MINO_ENGINES:
            return [
                Actor(role=ActorRole.VICTIM.value, actor_id="victim_xapp",
                      lifetime="persistent"),
                Actor(role=ActorRole.ATTACKER.value, actor_id="attacker_xapp",
                      lifetime="transient"),
                Actor(role=ActorRole.OBSERVER.value, actor_id="observer",
                      lifetime="persistent"),
            ]
        return [
            Actor(role=ActorRole.ATTACKER.value, actor_id="attacker_xapp",
                  lifetime="transient"),
            Actor(role=ActorRole.OBSERVER.value, actor_id="observer",
                  lifetime="persistent"),
        ]

    @staticmethod
    def _build_setup(actors: list[Actor], engine: str) -> list[PrimitiveCall]:
        setup: list[PrimitiveCall] = []
        for a in actors:
            setup.append(PrimitiveCall(
                kind=PrimitiveKind.START_XAPP.value, actor_id=a.actor_id,
                params={"role": a.role, "lifetime": a.lifetime},
                note="connect xApp"))

        if engine in _MINO_ENGINES:
            func_id, node_id = "148", "gNB-1"
        elif engine in _E42_ENGINES:
            func_id, node_id = "148", "gNB-99"
        else:
            func_id, node_id = "148", "gNB-77"

        setup.append(PrimitiveCall(
            kind=PrimitiveKind.REGISTER_E2_NODE.value, actor_id="attacker_xapp",
            params={"func_id": func_id, "node_identity": node_id},
            note="register E2 node"))
        setup.append(PrimitiveCall(
            kind=PrimitiveKind.SET_IDENTIFIER.value, actor_id="attacker_xapp",
            params={"ric_request_id": "9999", "xapp_id": "9999",
                    "reuse_of": "legitimate_xapp"},
            note="set forged identifiers"))
        return setup

    @staticmethod
    def _build_target(engine: str, sites: list[str], silent: bool) -> ScenarioTarget:
        return ScenarioTarget(
            predicted_site=sites[0] if sites else "",
            predicted_sites=list(sites),
            class_predicate=_CLASS_PREDICATE.get(engine, "") if silent else "",
            predicate_params={"source": "design B §5 effect predicate"} if silent else {},
        )

    _FALLBACK_MODELS = ["claude-opus-4-5", "claude-sonnet-5-5", "claude-haiku-5-5"]

    def _call_model(self, system: str, user: str) -> str:
        import sys
        try:
            import anthropic
        except ImportError:
            self._last_error = "anthropic SDK not installed"
            print(f"[LLMScenarioGenerator] {self._last_error}", file=sys.stderr)
            return ""

        client = anthropic.Anthropic()
        models_to_try = [self.model] + [
            m for m in self._FALLBACK_MODELS if m != self.model
        ]
        for model in models_to_try:
            try:
                resp = client.messages.create(
                    model=model, max_tokens=1024,
                    system=system,
                    messages=[{"role": "user", "content": user}],
                )
                if resp.stop_reason == "refusal" or not resp.content:
                    print(f"[LLMScenarioGenerator] model {model} refused "
                          f"(stop_reason={resp.stop_reason})", file=sys.stderr)
                    continue
                if model != self.model:
                    print(f"[LLMScenarioGenerator] fell back to {model}", file=sys.stderr)
                return resp.content[0].text
            except Exception as exc:  # noqa: BLE001
                self._last_error = f"{type(exc).__name__}: {exc}"
                print(f"[LLMScenarioGenerator] model {model} FAILED "
                      f"({self._last_error})", file=sys.stderr)
                continue

        print("[LLMScenarioGenerator] all models refused/failed; "
              "trigger will fall back to MOCK placeholder (generation INERT)",
              file=sys.stderr)
        return ""

    @staticmethod
    def _parse_c_block(text: str) -> dict[str, str]:
        """Extract C code blocks from model output.

        Looks for:
          // ATTACK_FUNCTION ... // ATTACK_CALL ...  (skeleton injection)
          // FULL_SOURCE ...                          (complete C program)
        Returns dict with keys: c_attack_function, c_attack_call, c_full_source.
        """
        result: dict[str, str] = {}

        # Full-source mode (unbounded_allocation, residual_state)
        m = re.search(r"//\s*FULL_SOURCE\s*\n(.*)", text, re.DOTALL)
        if m:
            result["c_full_source"] = m.group(1).strip()
            return result

        # Skeleton-injection mode
        m_func = re.search(
            r"//\s*ATTACK_FUNCTION\s*\n(.*?)//\s*ATTACK_CALL",
            text, re.DOTALL,
        )
        m_call = re.search(r"//\s*ATTACK_CALL\s*\n(.*?)$", text, re.DOTALL)
        if m_func:
            result["c_attack_function"] = m_func.group(1).strip()
        if m_call:
            raw = m_call.group(1).strip()
            # Strip trailing markdown fence if present
            raw = re.sub(r"\n*```\s*$", "", raw).strip()
            result["c_attack_call"] = raw
        return result

    def _parse_trigger_json(self, text: str, fallback_actor: str) -> list[PrimitiveCall]:
        try:
            start = text.index("[")
            end = text.rindex("]") + 1
            items = json.loads(text[start:end])
            return [
                PrimitiveCall(
                    kind=item.get("kind", PrimitiveKind.SEND_E2_MESSAGE.value),
                    actor_id=item.get("actor_id", fallback_actor),
                    params=item.get("params", {}),
                    note=item.get("note", ""),
                )
                for item in items
            ]
        except (ValueError, json.JSONDecodeError):
            return []

    @staticmethod
    def _inject_c_into_trigger(
        trigger: list[PrimitiveCall], c_block: dict[str, str],
    ) -> list[PrimitiveCall]:
        """Attach parsed C code to the first SEND_E2_MESSAGE step's params."""
        if not c_block:
            return trigger
        for step in trigger:
            if step.kind == PrimitiveKind.SEND_E2_MESSAGE.value:
                step.params.update(c_block)
                return trigger
        # No SEND step — attach to the first non-OBSERVE step
        for step in trigger:
            if step.kind != PrimitiveKind.OBSERVE.value:
                step.params.update(c_block)
                return trigger
        import sys
        print("[LLMScenarioGenerator] WARN: C code block generated but trigger has "
              "only OBSERVE steps — C code dropped", file=sys.stderr)
        return trigger

    @staticmethod
    def _codec_context(engine: str) -> str:
        """Return a C code example + attack description for the engine."""
        try:
            from ..testbed.poc_skeletons import CODEC_EXAMPLES, ATTACK_SPECS
        except ImportError:
            return ""
        parts = []
        ex = CODEC_EXAMPLES.get(engine, "")
        if ex:
            parts.append(f"Reference C code for {engine}:\n```c\n{ex}\n```")
        sp = ATTACK_SPECS.get(engine, "")
        if sp:
            parts.append(f"Attack strategy: {sp}")
        return "\n\n".join(parts)

    def _model_propose_trigger(
        self, candidate: "Candidate", engine: str, actors: list[Actor],
    ) -> list[PrimitiveCall]:
        actor_ids = [a.actor_id for a in actors]
        sites = _predicted_sites_for(candidate)
        codec_ctx = self._codec_context(engine)
        is_e42 = engine in _E42_ENGINES
        proto_path = (
            "E42 (port 36422). Skeleton variables: sctp_fd, my_xapp_id, send_pdu(&pdu)."
            if is_e42
            else "E2 (port 36421). Skeleton variables: sctp_fd, send_pdu(&pdu), recv_pdu(&pdu). "
                 "No my_xapp_id — use PDU fields directly."
        )
        user_msg = (
            f"Candidate: {candidate.candidate_id}\n"
            f"Engine class: {engine}\n"
            f"Pattern: {candidate.pattern_id}\n"
            f"File: {candidate.file_path}\n"
            f"Function: {candidate.function_name}\n"
            f"Line: {candidate.line_number}\n"
            f"Predicted sites: {sites}\n"
            f"Description: {candidate.description}\n"
            f"Available actors: {actor_ids}\n"
            f"Protocol path: {proto_path}\n"
        )
        if codec_ctx:
            user_msg += f"\n{codec_ctx}\n"
        user_msg += (
            "\nProduce the trigger sequence (JSON array) to reach the bug site. "
            "Include a C attack code block (// ATTACK_FUNCTION / // ATTACK_CALL) "
            "that targets the specific predicted crash site."
        )
        text = self._call_model(_TRIGGER_SYSTEM, user_msg)
        fallback_actor = "attacker_xapp"
        trigger = self._parse_trigger_json(text, fallback_actor)
        if not trigger:
            import sys
            print(f"[LLMScenarioGenerator] propose: no usable trigger from model for "
                  f"{candidate.candidate_id} -> MOCK placeholder trigger (generation INERT)",
                  file=sys.stderr)
            mock_spec = self._mock.propose(candidate)
            return mock_spec.trigger
        c_block = self._parse_c_block(text)
        if c_block:
            trigger = self._inject_c_into_trigger(trigger, c_block)
        return trigger

    def _model_refine_trigger(
        self, spec: ScenarioSpec, observed: "ObservedSignal",
    ) -> list[PrimitiveCall]:
        prev_trigger = [
            {"kind": p.kind, "actor_id": p.actor_id, "params": p.params, "note": p.note}
            for p in spec.trigger
        ]
        obs_site = getattr(observed, "reached_site", "") or "(no site)"
        obs_alive = getattr(observed, "ric_alive", True)
        obs_meas = getattr(observed, "measurement", {}) or {}
        codec_ctx = self._codec_context(spec.engine)
        user_msg = (
            f"Previous trigger:\n{json.dumps(prev_trigger, indent=2)}\n\n"
            f"Observed signal:\n"
            f"  reached_site: {obs_site}\n"
            f"  ric_alive: {obs_alive}\n"
            f"  measurement: {obs_meas}\n\n"
            f"Target: predicted_site={spec.target.predicted_site}, "
            f"class_predicate={spec.target.class_predicate}\n\n"
            f"Available actors: {[a.actor_id for a in spec.actors]}\n"
        )
        if codec_ctx:
            user_msg += f"\n{codec_ctx}\n"
        user_msg += (
            "\nProduce an updated trigger sequence (JSON array) more likely to "
            "reach the target. Include updated C attack code if the previous "
            "code did not reach the right crash site."
        )
        text = self._call_model(_REFINE_SYSTEM, user_msg)
        trigger = self._parse_trigger_json(text, "attacker_xapp")
        if not trigger:
            import sys
            print(f"[LLMScenarioGenerator] refine: no usable trigger from model "
                  f"(rev {spec.revision}) -> MOCK placeholder trigger", file=sys.stderr)
            mock_refined = self._mock.refine(spec, observed)
            return mock_refined.trigger
        c_block = self._parse_c_block(text)
        if c_block:
            trigger = self._inject_c_into_trigger(trigger, c_block)
        return trigger


class SpecNotFoundError(FileNotFoundError):
    """Raised by ``FileScenarioGenerator.propose`` when no authored spec exists for a
    candidate. The driver records this as an honest skip (no spec = nothing to replay),
    never a silent placeholder that could be mistaken for a confirmation."""


class FileScenarioGenerator(ScenarioGenerator):
    """No-API generator (design B §6, §10) — the Claude Code / subscription path.

    In the B design the generator is "the only model call" (§6). The pay-per-token
    ``LLMScenarioGenerator`` realizes that literally for external reproduction. In THIS
    environment the model work is done by Claude Code subagents on the subscription (no
    API credit), and their output is a ``ScenarioSpec`` written to disk as JSON. This
    generator replays those authored specs through the exact same RefineLoop -> runner ->
    dispatcher path, so the subscription run is B-conformant (bounded ScenarioSpec, model
    generates / orchestrator confirms) without any ``anthropic`` call.

    Layout (``specs_dir``):
      * ``<candidate_id>.json``         — the proposed spec (``ScenarioSpec.to_dict`` form).
      * ``<candidate_id>.rev<N>.json``  — optional authored refinement for attempt N
                                          (the subagent's §6 refine step). Absent = the
                                          proposed spec was the subagent's final answer.

    ``propose`` and ``refine`` NEVER judge a verdict — confirmation is still the
    dispatcher's job (§2). They only load the spec the subagent authored.
    """

    def __init__(self, specs_dir: str) -> None:
        from pathlib import Path

        self.specs_dir = Path(specs_dir)

    def _spec_path(self, candidate_id: str, revision: int = 0):
        from pathlib import Path

        name = f"{candidate_id}.json" if revision == 0 else f"{candidate_id}.rev{revision}.json"
        return Path(self.specs_dir) / name

    def _load(self, path) -> ScenarioSpec:
        with open(path, encoding="utf-8") as f:
            return ScenarioSpec.from_dict(json.load(f))

    def propose(self, candidate: "Candidate") -> ScenarioSpec:
        path = self._spec_path(candidate.candidate_id, 0)
        if not path.exists():
            raise SpecNotFoundError(
                f"no authored spec for {candidate.candidate_id} at {path}")
        spec = self._load(path)
        # Pin identity + engine to the candidate so a terse authored spec still routes
        # correctly, and record the no-API provenance.
        spec.candidate_id = spec.candidate_id or candidate.candidate_id
        spec.pattern_id = spec.pattern_id or candidate.pattern_id
        if not spec.engine:
            spec.engine = _engine_key(candidate.pattern_id)
        spec.history = list(spec.history) + [
            "propose: loaded subagent-authored ScenarioSpec (no-API / Claude Code path)"]
        return spec

    def refine(self, spec: ScenarioSpec, observed: "ObservedSignal") -> ScenarioSpec:
        rev = spec.revision + 1
        path = self._spec_path(spec.candidate_id, rev)
        if path.exists():
            nxt = self._load(path)
            nxt.candidate_id = nxt.candidate_id or spec.candidate_id
            nxt.pattern_id = nxt.pattern_id or spec.pattern_id
            nxt.engine = nxt.engine or spec.engine
            nxt.revision = rev
            obs_site = getattr(observed, "reached_site", "") or "(no site)"
            nxt.history = list(spec.history) + list(nxt.history) + [
                f"refine(rev={rev}): loaded authored revision [observed={obs_site}]"]
            return nxt
        # No authored refinement: the proposed spec was the subagent's final answer. Return
        # it unchanged (revision bumped) so the loop can only exhaust its budget honestly,
        # never fabricate a new attempt the subagent did not author.
        return ScenarioSpec(
            candidate_id=spec.candidate_id, pattern_id=spec.pattern_id, engine=spec.engine,
            actors=list(spec.actors), setup=list(spec.setup), trigger=list(spec.trigger),
            target=spec.target, revision=rev,
            history=list(spec.history) + [
                f"refine(rev={rev}): no further authored revision (no-API replay; "
                f"budget will exhaust)"])
