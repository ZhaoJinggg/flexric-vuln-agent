"""Vetting Agent -- code-specification cross-checking to filter false positives.

Implements iFinder's Vetting Agent (VA) adapted for the RIC:
1. Locate the candidate's message in the O-RAN procedure specification
2. Map prerequisite messages/states to code handlers
3. Re-evaluate feasibility with the expanded context
"""

from __future__ import annotations

import json
import logging
from typing import Any

from .base import BaseAgent, Candidate
from ..spec_loader import get_procedure_name, get_spec_sections, load_specs

logger = logging.getLogger(__name__)

VETTING_SYSTEM_PROMPT = """\
You are a security vetting agent for FlexRIC v2.0.0, an open-source \
Near-RT RAN Intelligent Controller (O-RAN).

Your task is to determine whether a vulnerability candidate reported by \
the Discovery Agent is a TRUE positive or a FALSE positive.

## Method: Code-Specification Cross-Checking

For each candidate:

1. **Locate in specification**: Identify which O-RAN E2AP procedure the \
candidate's message belongs to (e.g., RIC Subscription, RIC Indication). \
The relevant O-RAN specification text is provided below for each candidate. \
Compare the code behavior against the specification requirements.

2. **Cross-check against spec**: Using the provided spec excerpts, check:
   - Does the spec REQUIRE the validation that the candidate says is missing?
   - Does the spec define mandatory IEs, range constraints, or error handling \
     that the code does not implement?
   - Are there WG11 security requirements (e.g., REQ-SEC-API-11 on input \
     validation) that the code violates?

3. **Expand context**: Identify the code handlers for ALL messages in \
the procedure, not just the flagged one. Read these handlers to check \
whether the required validation might be performed in an earlier step \
(e.g., during E2 Setup or E42 Setup).

4. **Re-evaluate feasibility**: With the expanded context, determine:
   - Is the dangerous operation actually reachable from an attacker-controlled message?
   - Is the validation truly missing, or is it performed elsewhere in the procedure?
   - Can the attacker control the relevant field values?
   - Does the execution path require prerequisite state that limits exploitability?
   - Does the spec explicitly require the missing check, or is it merely \
     a best-practice recommendation?

## Output Format

For each candidate, output a JSON object:
- candidate_id: the original ID
- feasible: true or false
- rationale: detailed explanation of why the candidate is or is not feasible
- spec_basis: which spec section(s) and requirement ID(s) support your conclusion
- expanded_context: list of additional functions/files examined
- prerequisite_steps: what state must exist for the vulnerability to trigger

Be conservative: only mark as feasible if you are confident the validation \
is truly missing AND the spec requires it (or it violates a WG11 security \
requirement). When in doubt, explain what additional context would be needed.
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

        for c in candidates:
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

        user_message = f"""\
## Source Code Directory
{self.source_dir}

## Candidates to Vet
{json.dumps(candidate_descriptions, indent=2)}

## O-RAN Procedure Context
The FlexRIC subscription flow involves these procedures:
- E2 Setup: E2 node registers with the RIC, advertising RAN functions
- E42 Setup: xApp registers with the RIC via the E42 (FlexRIC-private) interface
- RIC Subscription: xApp requests data from an E2 node via the RIC
- RIC Indication: E2 node sends data to the RIC for forwarding to xApps
- RIC Subscription Delete: xApp or RIC removes a subscription

Each procedure has prerequisite state. For example, a subscription request \
requires a prior E2 Setup (so the E2 node is known) and a prior E42 Setup \
(so the xApp is registered).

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
