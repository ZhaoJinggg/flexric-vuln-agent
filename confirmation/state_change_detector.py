"""Layer 2 confirmation: LLM-based state-change detection with citation requirement.

For vulnerabilities that do not crash the RIC (authorization bypasses,
isolation violations, state corruption), the LLM reads runtime logs and
must cite specific log evidence for any state-change verdict.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

import anthropic


@dataclass
class StateChangeResult:
    """Result of state-change detection."""

    state_change_detected: bool
    description: str = ""
    cited_evidence: list[str] | None = None
    confidence: str = ""  # "high", "medium", "low"
    limitation: str = ""

    @property
    def summary(self) -> str:
        if not self.state_change_detected:
            return f"No state change detected. {self.limitation}"
        parts = [f"STATE CHANGE: {self.description}"]
        if self.confidence:
            parts.append(f"Confidence: {self.confidence}")
        if self.cited_evidence:
            parts.append(f"Evidence lines: {len(self.cited_evidence)}")
        if self.limitation:
            parts.append(f"Limitation: {self.limitation}")
        return "; ".join(parts)


STATE_CHANGE_SYSTEM_PROMPT = """\
You are a security log analyst examining runtime logs from FlexRIC v2.0.0, \
an open-source Near-RT RAN Intelligent Controller.

Your task is to determine whether a specific state-change vulnerability was \
triggered by analyzing the RIC's runtime logs.

## Rules

1. **Citation required**: Every claim about state change MUST cite specific \
log lines as evidence. Quote the exact log line(s) that support your conclusion.

2. **Conservative judgment**: If the logs are ambiguous or insufficient to \
determine whether the state change occurred, say so explicitly. Do NOT \
guess or infer beyond what the logs show.

3. **Known limitations**: FlexRIC's logging may not capture all state changes. \
For example, subscription deletion logs do not record the initiator identity \
(relevant to CVE-2026-37233). State your confidence level and any limitations.

## Output Format

Output a JSON object:
- state_change_detected: true/false
- description: what state change was observed
- cited_evidence: list of exact log lines that support the conclusion
- confidence: "high", "medium", or "low"
- limitation: any limitation of the log-based analysis
"""


class StateChangeDetector:
    """LLM-based state-change detection with citation requirement."""

    def __init__(
        self,
        model: str = "claude-opus-4-5-20251101",
        max_tokens: int = 4096,
    ):
        self.model = model
        self.max_tokens = max_tokens
        self.client = anthropic.Anthropic()

    def check(
        self,
        candidate_description: str,
        log_text: str,
        pre_state: str = "",
        post_state: str = "",
    ) -> StateChangeResult:
        """Analyze logs for state-change evidence.

        Args:
            candidate_description: Description of the expected state change.
            log_text: Runtime logs from the test execution.
            pre_state: Optional description of state before the test.
            post_state: Optional description of state after the test.

        Returns:
            StateChangeResult with the analysis.
        """
        user_message = f"""\
## Vulnerability Under Test
{candidate_description}

## Pre-Test State
{pre_state or "(not recorded)"}

## Post-Test State
{post_state or "(not recorded)"}

## Runtime Logs
```
{log_text[:8000]}
```

## Instructions
Analyze these logs to determine whether the described state change occurred.
You MUST cite specific log lines as evidence. If the logs are insufficient
to make a determination, explain why.
"""

        try:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                temperature=0.0,
                system=STATE_CHANGE_SYSTEM_PROMPT,
                messages=[{"role": "user", "content": user_message}],
            )

            response_text = response.content[0].text if response.content else ""
            return self._parse_result(response_text)

        except Exception as exc:
            return StateChangeResult(
                state_change_detected=False,
                limitation=f"LLM analysis failed: {exc}",
            )

    def _parse_result(self, response_text: str) -> StateChangeResult:
        """Parse the LLM's JSON response into a StateChangeResult."""
        json_match = re.search(r"\{[\s\S]*\}", response_text)
        if json_match:
            try:
                data = json.loads(json_match.group())
                return StateChangeResult(
                    state_change_detected=data.get("state_change_detected", False),
                    description=data.get("description", ""),
                    cited_evidence=data.get("cited_evidence", []),
                    confidence=data.get("confidence", ""),
                    limitation=data.get("limitation", ""),
                )
            except json.JSONDecodeError:
                pass

        return StateChangeResult(
            state_change_detected=False,
            limitation="Could not parse LLM response",
        )
