"""Vetting Agent -- code-specification cross-checking to filter false positives.

Implements iFinder's Vetting Agent (VA) adapted for the RIC:
1. Locate the candidate's message in the O-RAN procedure specification
2. Map prerequisite messages/states to code handlers
3. Re-evaluate feasibility with the expanded context
"""

from __future__ import annotations

import json
from typing import Any

from .base import BaseAgent, Candidate

VETTING_SYSTEM_PROMPT = """\
You are a security vetting agent for FlexRIC v2.0.0, an open-source \
Near-RT RAN Intelligent Controller (O-RAN).

Your task is to determine whether a vulnerability candidate reported by \
the Discovery Agent is a TRUE positive or a FALSE positive.

## Method: Code-Specification Cross-Checking

For each candidate:

1. **Locate in specification**: Identify which O-RAN E2AP procedure the \
candidate's message belongs to (e.g., RIC Subscription, RIC Indication). \
Consider the full procedure including prerequisite steps (E2 Setup, \
E42 Setup, prior subscriptions).

2. **Expand context**: Identify the code handlers for ALL messages in \
the procedure, not just the flagged one. Read these handlers to check \
whether the required validation might be performed in an earlier step \
(e.g., during E2 Setup or E42 Setup).

3. **Re-evaluate feasibility**: With the expanded context, determine:
   - Is the dangerous operation actually reachable from an attacker-controlled message?
   - Is the validation truly missing, or is it performed elsewhere in the procedure?
   - Can the attacker control the relevant field values?
   - Does the execution path require prerequisite state that limits exploitability?

## Output Format

For each candidate, output a JSON object:
- candidate_id: the original ID
- feasible: true or false
- rationale: detailed explanation of why the candidate is or is not feasible
- expanded_context: list of additional functions/files examined
- prerequisite_steps: what state must exist for the vulnerability to trigger

Be conservative: only mark as feasible if you are confident the validation \
is truly missing. When in doubt, explain what additional context would be needed.
"""


class VettingAgent(BaseAgent):
    """Cross-checks candidates against specifications and expanded code context."""

    def __init__(self, source_dir: str, **kwargs: Any):
        super().__init__(name="vetting", source_dir=source_dir, **kwargs)

    def run(self, candidates: list[Candidate]) -> list[Candidate]:
        """Vet each candidate and update its feasibility fields.

        Args:
            candidates: Candidates from the Discovery Agent.

        Returns:
            The same candidate list with feasible/vetting_rationale filled in.
        """
        if not candidates:
            return candidates

        # Build a description of all candidates for the vetting prompt
        candidate_descriptions = []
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

## Instructions
For each candidate, expand the code context to include the handlers for \
prerequisite messages in the same procedure. Determine whether the \
reported validation gap is real or whether validation happens elsewhere. \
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
                        c.vetting_rationale = r.get("rationale", "")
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
