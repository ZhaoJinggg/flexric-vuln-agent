"""Discovery Agent -- pattern-guided backward code analysis on FlexRIC source.

Implements iFinder's Discovery Agent (DA) adapted for the RIC:
1. Locate IE usages matching a vulnerability pattern
2. Construct execution path via backward caller-chain analysis
3. Check whether the required validation is missing
"""

from __future__ import annotations

import json
import uuid
from typing import Any

from .base import BaseAgent, Candidate

DISCOVERY_SYSTEM_PROMPT = """\
You are a security-focused code analysis agent examining FlexRIC v2.0.0, \
an open-source Near-RT RAN Intelligent Controller (O-RAN).

Your task is to find implicit-trust vulnerabilities (iTrues) in the E2AP/E42 \
message-handling code by applying a detection pattern to the source code.

## Method: Backward Analysis from Dangerous Operations

For each detection pattern you receive, you must audit every entry point \
and protocol IE listed in the coverage map. For each message handler:

1. **Locate dangerous operations** (the sink): Use grep and read_file to \
find code locations where the pattern's "dangerous_operation" occurs -- \
for example, pointer dereference without NULL check, memcpy with \
unchecked length, lookup by ID without existence check, or allocation \
without capacity check. Search across .c and .h files.

2. **Trace backward to the message handler** (sink-to-source): From each \
dangerous operation, trace backward through the call chain (using grep \
for the function name as callee) until you reach a message-handling \
entry point. Record the complete call chain from entry point to the \
dangerous operation. Also note the data flow: how the attacker-controlled \
IE value reaches the dangerous operation through variables and parameters.

3. **Check for missing validation**: Read each function along the call \
chain. Determine whether the validation described in the pattern's \
"missing_validation" field is present ANYWHERE before the dangerous \
operation. Check for: conditionals, assertions, bounds checks, NULL \
checks, existence lookups, or any guard that would prevent exploitation. \
If the validation is truly absent along the entire path, report an \
iTrue candidate.

## Coverage Requirement

You MUST attempt to audit every entry point in the list provided. For each \
entry point, examine its handler and the IEs it processes. Favor recall: \
it is better to report a candidate that the Vetting Agent later filters \
than to miss a real vulnerability. Skip an entry point only if you confirm \
its handler does not exist in the codebase, and note any skipped entry \
points.

## Output Format

For each candidate found, output a JSON object with these fields:
- candidate_id: a unique identifier (e.g., "DA-001")
- pattern_id: which pattern matched
- trigger_message: the protocol message type (e.g., "RIC_SUBSCRIPTION_REQUEST")
- trigger_ie: the top-level IE involved (e.g., "RIC-Event-Trigger-Definition")
- ie_field: the specific sub-field or value within the IE
- vulnerable_site: object with {file, line, function, dangerous_operation}
- call_chain: list of functions from entry point to dangerous operation
- data_flow: how the attacker-controlled value reaches the dangerous operation
- missing_validation: what validation is absent
- entry_point: the message-handling entry function
- file_path: file containing the dangerous operation
- function_name: function containing the dangerous operation
- line_number: approximate line number
- description: explanation of the vulnerability
- severity: "high", "medium", or "low"
- attacker: "xApp" or "RAN node" (who sends the trigger message)
- protocol_path: "E2AP" or "E42"
- network_function: which RIC component is affected (e.g., "nearRT-RIC")

Output ALL candidates as a JSON array. Favor recall over precision -- the \
Vetting Agent will filter false positives.

Important: Use the tools to read files and search for patterns. Do NOT \
hallucinate file contents. Use absolute paths.
"""


class DiscoveryAgent(BaseAgent):
    """Applies vulnerability patterns to FlexRIC source via backward analysis."""

    def __init__(self, source_dir: str, **kwargs: Any):
        super().__init__(name="discovery", source_dir=source_dir, **kwargs)

    def run(
        self,
        pattern: dict[str, Any],
        entry_points: list[dict[str, Any]],
    ) -> list[Candidate]:
        """Run discovery for one pattern across the given entry points.

        Args:
            pattern: A pattern dict from patterns.yaml.
            entry_points: List of entry-point dicts from entry_points.yaml.

        Returns:
            List of Candidate objects found by the agent.
        """
        # Build the user message with the pattern and entry points
        entry_point_text = "\n".join(
            f"- {ep['function']} ({ep['protocol']}, {ep['direction']}): {ep['description']}"
            for ep in entry_points
        )

        user_message = f"""\
## Source Code Directory
{self.source_dir}

## Detection Pattern
- **Pattern ID**: {pattern['id']}
- **Name**: {pattern['name']}
- **Description**: {pattern['description']}
- **Element**: {pattern['element']}
- **Dangerous Operation**: {pattern['dangerous_operation']}
- **Missing Validation**: {pattern['missing_validation']}
- **Examples**: {json.dumps(pattern.get('examples', []))}

## Entry Points to Analyze
{entry_point_text}

## Instructions
Apply this detection pattern to the FlexRIC v2.0.0 source code. \
Start by locating code that matches the dangerous operation, then trace \
backward to the entry points. Check whether the required validation exists \
anywhere along the path. Report all candidates as a JSON array.

Begin your analysis now. Use the tools to read and search the source code.
"""

        # Run the tool-use loop
        response_text = self._run_tool_loop(
            system_prompt=DISCOVERY_SYSTEM_PROMPT,
            user_message=user_message,
            max_rounds=25,
        )

        # Parse candidates from the response
        return self._parse_candidates(response_text, pattern)

    def _parse_candidates(
        self, response_text: str, pattern: dict[str, Any]
    ) -> list[Candidate]:
        """Extract Candidate objects from the agent's JSON response."""
        candidates = []

        # Try to find a JSON array in the response
        import re

        json_match = re.search(r"\[[\s\S]*\]", response_text)
        if json_match:
            try:
                raw_list = json.loads(json_match.group())
                for item in raw_list:
                    cid = item.get("candidate_id", str(uuid.uuid4())[:8])
                    c = Candidate(
                        candidate_id=cid,
                        pattern_id=pattern["id"],
                        entry_point=item.get("entry_point", ""),
                        file_path=item.get("file_path", ""),
                        function_name=item.get("function_name", ""),
                        line_number=item.get("line_number"),
                        description=item.get("description", ""),
                        execution_path=item.get("execution_path", []),
                        ie_field=item.get("ie_field", ""),
                        missing_validation=item.get("missing_validation", ""),
                        severity=item.get("severity", ""),
                        attacker=item.get("attacker", ""),
                        protocol_path=item.get("protocol_path", ""),
                        stage_produced="discovery",
                    )
                    candidates.append(c)
            except json.JSONDecodeError:
                pass

        # If JSON parsing failed, create a single candidate from the text
        if not candidates and "candidate" in response_text.lower():
            c = Candidate(
                candidate_id=str(uuid.uuid4())[:8],
                pattern_id=pattern["id"],
                entry_point="unknown",
                file_path="unknown",
                function_name="unknown",
                description=response_text[:2000],
                stage_produced="discovery",
            )
            candidates.append(c)

        return candidates
