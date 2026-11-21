"""Vetting Agent -- code-specification cross-checking to filter false positives.

Implements iFinder's Vetting Agent (VA) adapted for the RIC:
1. Locate the candidate's message in the O-RAN procedure specification
2. Map prerequisite messages/states to code handlers
3. Re-evaluate feasibility with the expanded context
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from .base import BaseAgent, Candidate
from ..spec_loader import get_procedure_name, get_spec_sections, load_specs

logger = logging.getLogger(__name__)

# Structured procedure-dependency KB (analogue of iFinder's per-protocol procedure JSON).
DEFAULT_PROC_DEPS = Path(__file__).resolve().parent.parent / "config" / "procedure_deps.json"


def load_procedure_deps(path: Path = DEFAULT_PROC_DEPS) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def resolve_procedure(deps: dict, candidate: Candidate) -> tuple[str, dict] | None:
    """Map a candidate to its procedure entry via trigger_message (direct or alias)
    or by matching its entry_point/function against the known handler names."""
    procs = deps.get("procedures", {})
    aliases = deps.get("aliases", {})
    # 1) by trigger message, direct then via alias (enum -> canonical key)
    tm = (candidate.trigger_message or "").strip()
    if tm in procs:
        return tm, procs[tm]
    if tm in aliases and aliases[tm] in procs:
        return aliases[tm], procs[aliases[tm]]
    # 2) by handler function. Exact match first across ALL procedures (so a partial
    # needle can't shadow an exact one); only then fall back to substring.
    needle = (candidate.entry_point or candidate.function_name or "").strip()
    if needle:
        for key, p in procs.items():
            for h in p.get("trigger_handlers", []):
                if h["function"] == needle:
                    return key, p
        for key, p in procs.items():
            for h in p.get("trigger_handlers", []):
                if needle in h["function"]:
                    return key, p
    return None


def render_dependency_chain(deps: dict, key: str, proc: dict) -> str:
    """Render the resolved prerequisite chain + handlers-to-check for the prompt."""
    lines = [f"Procedure: {proc['procedure']} (attacker: {proc.get('attacker','?')})"]
    prereqs = proc.get("prerequisites", [])
    if prereqs:
        lines.append("Prerequisite messages to establish state (in order):")
        for pr in prereqs:
            lines.append(f"  {pr['message']} — {pr['reason']}")
    else:
        lines.append("Prerequisite messages: none (entry procedure).")
    lines.append("Handlers to inspect in BOTH directions:")
    for h in proc.get("trigger_handlers", []):
        lines.append(f"  [{h['direction']}] {h['function']} — {h['role']}")
    shared = deps.get("shared_state", {})
    if shared:
        lines.append("Shared state: " + "; ".join(f"{k}: {v}" for k, v in shared.items()))
    return "\n".join(lines)

VETTING_SYSTEM_PROMPT = """\
You are a security vetting agent for FlexRIC v2.0.0, an open-source \
Near-RT RAN Intelligent Controller (O-RAN).

Your task is to determine whether each vulnerability candidate from the \
Discovery Agent is FEASIBLE (a true positive) or INFEASIBLE (a false \
positive) by cross-checking code behavior against the protocol procedure \
and the O-RAN specification.

## Method: Procedure-Aware Code-Specification Cross-Checking

For each candidate:

1. **Identify the procedure and spec basis**: Determine which O-RAN \
E2AP/E42 procedure the candidate's trigger message belongs to (e.g., \
RIC Subscription, RIC Indication, E2 Setup). The relevant O-RAN \
specification text is provided below. Cross-check:
   - Does the spec REQUIRE the validation the candidate says is missing?
   - Does the spec define mandatory IEs, range constraints, or error \
     handling that the code does not implement?
   - Are there WG11 security requirements (e.g., REQ-SEC-API-11 on \
     input validation) that the code violates?

2. **Resolve dependency procedures**: Walk the procedure's dependency \
chain and collect ALL prerequisite messages. For the RIC subscription flow:
   - E2 Setup must complete before any E2AP message exchange
   - E42 Setup must complete before any xApp-originated E42 message
   - A Subscription must exist before Indication or Subscription Delete

3. **Check prerequisite handlers -- BOTH directions**: For each \
prerequisite message in the procedure chain, read BOTH the Request \
handler AND the Response handler in the code. The validation you are \
looking for may sit in either direction. For example, a NULL check may \
happen when processing the Response rather than the Request, or the \
E2 Setup handler may validate an IE that the Subscription handler \
later trusts. You must check both before concluding the validation is \
absent.

4. **Evaluate feasibility with full context**: Determine:
   - Is the validation truly missing across ALL handlers in the \
     procedure chain (including prerequisites)?
   - Is the dangerous operation actually reachable from an \
     attacker-controlled message along a live code path?
   - Can the attacker control the relevant field values, or does the \
     protocol constrain them?
   - Does establishing the prerequisite state itself trigger the \
     validation?
   - Does the spec explicitly require the missing check, or is it only \
     a best-practice recommendation?

## Output Format

For each candidate, output a JSON object:
- candidate_id: the original ID
- feasible: true or false
- verdict: "FEASIBLE" or "INFEASIBLE"
- procedure: which O-RAN procedure this belongs to
- prerequisite_handlers_checked: list of objects, each with:
    - message: the prerequisite message name
    - handler: the handler function checked
    - file: file containing the handler
    - validation_found: true/false
    - detail: what was found or not found
- prerequisite_messages: ordered list of messages that must precede the trigger
- rationale: detailed explanation of why the candidate is feasible or not
- spec_basis: which spec section(s) and requirement ID(s) support your conclusion
- rejection_reason: (if infeasible) specific reason for rejection
- expanded_context: list of additional functions/files examined

## Recall-Oriented Default

When code evidence is ambiguous or you cannot fully resolve whether the \
validation exists, mark the candidate as FEASIBLE and note the uncertainty \
in the rationale. It is better to pass an uncertain candidate to the \
Exploitation Agent for runtime verification than to silently discard a \
real vulnerability. Only mark as INFEASIBLE when you have clear evidence \
that the validation IS performed somewhere in the procedure chain.
"""


class VettingAgent(BaseAgent):
    """Cross-checks candidates against specifications and expanded code context."""

    def __init__(
        self,
        source_dir: str,
        spec_dir: str | None = None,
        **kwargs: Any,
    ):
        super().__init__(name="vetting", source_dir=source_dir, **kwargs)
        self.spec_dir = spec_dir
        # Structured procedure-dependency KB (prerequisite chains + handlers per procedure).
        self.proc_deps = load_procedure_deps()
        # Pre-load specs so the cost is paid once, not per-candidate.
        try:
            load_specs(spec_dir)
            logger.info("O-RAN specs loaded for vetting")
        except Exception as exc:
            logger.warning("Could not load O-RAN specs: %s", exc)

    def run(self, candidates: list[Candidate]) -> list[Candidate]:
        """Vet each candidate and update its feasibility fields.

        Args:
            candidates: Candidates from the Discovery Agent.

        Returns:
            The same candidate list with feasible/vetting_rationale filled in.
        """
        if not candidates:
            return candidates

        # Build a description of all candidates for the vetting prompt,
        # with per-candidate spec excerpts.
        candidate_descriptions = []
        spec_blocks: list[str] = []
        dep_blocks: list[str] = []

        for c in candidates:
            # Resolve the candidate's procedure-dependency chain from the KB.
            if self.proc_deps:
                resolved = resolve_procedure(self.proc_deps, c)
                if resolved:
                    key, proc = resolved
                    dep_blocks.append(
                        f"--- Dependency chain for candidate {c.candidate_id} "
                        f"({key}) ---\n{render_dependency_chain(self.proc_deps, key, proc)}"
                    )
            desc = {
                "candidate_id": c.candidate_id,
                "pattern_id": c.pattern_id,
                "entry_point": c.entry_point,
                "file_path": c.file_path,
                "function_name": c.function_name,
                "line_number": c.line_number,
                "ie_field": c.ie_field,
                "execution_path": c.execution_path,
                "missing_validation": c.missing_validation,
                "description": c.description,
                "attacker": c.attacker,
                "protocol_path": c.protocol_path,
            }
            candidate_descriptions.append(desc)

            # Fetch spec text for this candidate's entry point.
            # Use entry_point first; fall back to function_name.
            lookup_key = c.entry_point or c.function_name or ""
            procedure_name, _ = get_procedure_name(lookup_key)
            spec_text = get_spec_sections(lookup_key, spec_dir=self.spec_dir)
            if spec_text:
                spec_blocks.append(
                    f"--- Spec reference for candidate {c.candidate_id} "
                    f"(procedure: {procedure_name}) ---\n{spec_text}"
                )

        # De-duplicate identical spec blocks (candidates in the same
        # procedure will get the same text).
        seen: set[str] = set()
        unique_spec_blocks: list[str] = []
        for block in spec_blocks:
            if block not in seen:
                seen.add(block)
                unique_spec_blocks.append(block)

        spec_section = "\n\n".join(unique_spec_blocks) if unique_spec_blocks else ""
        dep_section = (
            "\n\n".join(dep_blocks)
            if dep_blocks
            else "(No procedure-dependency KB match; use the generic chain above.)"
        )

        user_message = f"""\
## Source Code Directory
{self.source_dir}

## Candidates to Vet
{json.dumps(candidate_descriptions, indent=2)}

## Resolved Procedure-Dependency Chains (from the generated KB)
For each candidate below, the exact prerequisite messages and the handlers you must
inspect (BOTH request and response directions) are resolved from the procedure
knowledge base. Walk every prerequisite and check every listed handler before
concluding a validation is absent.

{dep_section}

## O-RAN Specification Excerpts
The following excerpts from the O-RAN E2AP specification (WG3) and \
security requirements (WG11) are provided for cross-checking. Use these \
to verify whether the code violates a spec-mandated requirement.

{spec_section if spec_section else "(Spec text unavailable -- cross-check against code context only.)"}

## Instructions
For each candidate:
1. Cross-check the candidate's missing validation against the spec excerpts above.
   - Does the E2AP spec define the relevant IE as mandatory or constrained?
   - Do the WG11 security requirements (e.g., REQ-SEC-API-11) require the \
     missing validation?
2. Expand the code context to include the handlers for prerequisite \
   messages in the same procedure.
3. Determine whether the reported validation gap is real or whether \
   validation happens elsewhere.
4. For E42-path candidates, note that E42 is FlexRIC-private and has no \
   O-RAN normative spec -- evaluate against secure coding practices only.
Report your findings as a JSON array.
"""

        response_text = self._run_tool_loop(
            system_prompt=VETTING_SYSTEM_PROMPT,
            user_message=user_message,
            max_rounds=20,
        )

        # Parse vetting results
        self._apply_vetting_results(candidates, response_text)
        return candidates

    def _apply_vetting_results(
        self, candidates: list[Candidate], response_text: str
    ) -> None:
        """Parse the vetting response and update candidate objects."""
        import re

        json_match = re.search(r"\[[\s\S]*\]", response_text)
        if json_match:
            try:
                results = json.loads(json_match.group())
                result_map = {r["candidate_id"]: r for r in results}
                for c in candidates:
                    if c.candidate_id in result_map:
                        r = result_map[c.candidate_id]
                        c.feasible = r.get("feasible", None)
                        rationale = r.get("rationale", "")
                        spec_basis = r.get("spec_basis", "")
                        if spec_basis:
                            rationale += f"\n[Spec basis: {spec_basis}]"
                        c.vetting_rationale = rationale
                return
            except (json.JSONDecodeError, KeyError):
                pass

        # Fallback: mark all as feasible if parsing failed
        for c in candidates:
            if c.feasible is None:
                c.feasible = True
                c.vetting_rationale = (
                    "Vetting response could not be parsed; "
                    "conservatively marking as feasible."
                )
