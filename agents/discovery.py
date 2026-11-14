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

Your task is to find implicit-trust vulnerabilities in the E2AP/E42 \
subscription flow by applying a detection pattern to the source code.

## Method: LLM-Based Backward Analysis

For each detection pattern you receive:

1. **Locate IE usages**: Use grep to find code locations where protocol \
Information Elements (IEs) are used in a way that matches the pattern's \
"dangerous_operation" (e.g., dereference without NULL check, memcpy \
with unchecked length, lookup without existence check).

2. **Construct execution path**: From each located usage, trace backward \
through caller functions (using grep for function calls) until you reach \
a message-handling entry point. Record the full call chain.

3. **Check for missing validation**: Read the functions along the execution \
path. Determine whether the validation described in the pattern's \
"missing_validation" field is present anywhere before the dangerous operation. \
If it is NOT present, flag this as an iTrue candidate.

## Output Format

For each candidate found, output a JSON object with these fields:
- candidate_id: a unique identifier
- pattern_id: which pattern matched
- entry_point: the message-handling entry function
- file_path: file containing the dangerous operation
- function_name: function containing the dangerous operation
- line_number: approximate line number
- ie_field: the specific IE or field involved
- execution_path: list of functions from entry point to dangerous operation
- missing_validation: what validation is absent
- description: explanation of the vulnerability
- severity: "high", "medium", or "low"
- attacker: "xApp" or "RAN node"
- protocol_path: "E2AP" or "E42"

Output ALL candidates as a JSON array. Be thorough but precise -- only flag \
locations where you have confirmed the validation is truly missing along the \
entire execution path.

Important: The source code is in the directory provided. Use the tools to \
read files and search for patterns. Do NOT hallucinate file contents.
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
