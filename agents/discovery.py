"""Discovery Agent -- pattern-guided backward code analysis on FlexRIC source.

Implements iFinder's Discovery Agent (DA) adapted for the RIC:
1. Locate IE usages matching a vulnerability pattern
2. Construct execution path via backward caller-chain analysis
3. Check whether the required validation is missing
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from pathlib import Path
from typing import Any

from .base import BaseAgent, Candidate

logger = logging.getLogger(__name__)

# Generated message x IE catalog (produced by schema/gen_catalog.py from FlexRIC's
# E2AP/E42 ASN.1). This is the coverage map the DA must audit, replacing reliance on
# the hand-written entry_points list alone.
DEFAULT_CATALOG = Path(__file__).resolve().parent.parent / "config" / "message_ie_catalog.json"


def load_catalog(path: Path = DEFAULT_CATALOG) -> dict | None:
    """Load the generated message x IE catalog, or None if it hasn't been generated."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def coverage_map_text(catalog: dict) -> str:
    """Render the subscription-flow message x IE audit space for the DA prompt."""
    msgs = catalog.get("messages", {})
    flow = catalog.get("subscription_flow", list(msgs.keys()))
    lines: list[str] = []
    for m in flow:
        ies = msgs.get(m, [])
        ie_str = ", ".join(f"{ie['ie']}(id={ie['id']},{ie['presence']})" for ie in ies)
        lines.append(f"- {m}: {ie_str or '(no IEs)'}")
    return "\n".join(lines)


def catalog_audit_pairs(catalog: dict) -> list[tuple[str, str]]:
    """Every (message, IE) pair in the subscription-flow audit space."""
    msgs = catalog.get("messages", {})
    flow = catalog.get("subscription_flow", list(msgs.keys()))
    return [(m, ie["ie"]) for m in flow for ie in msgs.get(m, [])]


def _balanced_end(text: str, start: int, open_ch: str, close_ch: str) -> int:
    """Index just past the close that balances the open at `start`, or -1."""
    depth = 0
    for j in range(start, len(text)):
        if text[j] == open_ch:
            depth += 1
        elif text[j] == close_ch:
            depth -= 1
            if depth == 0:
                return j + 1
    return -1


def _first_candidate_array(text: str) -> list | None:
    """Return the first brace/bracket-balanced top-level JSON array that parses to a
    list of candidate objects. Robust to a trailing/leading "coverage" object that a
    greedy ``[...]`` match would otherwise swallow into invalid JSON."""
    i = 0
    while i < len(text):
        if text[i] == "[":
            end = _balanced_end(text, i, "[", "]")
            if end != -1:
                try:
                    arr = json.loads(text[i:end])
                except json.JSONDecodeError:
                    arr = None
                if isinstance(arr, list) and any(
                    isinstance(x, dict) and ("candidate_id" in x or "pattern_id" in x)
                    for x in arr
                ):
                    return arr
                i = end
                continue
        i += 1
    return None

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


# Schema-enforced reporting (iFinder report-tool pattern via Messages API).
REPORT_CANDIDATE_TOOL = {
    "name": "report_candidate",
    "description": (
        "Report ONE candidate found for this pattern. Call once per distinct "
        "finding, after you have read the sink and traced it back to an entry point."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "candidate_id": {"type": "string", "description": "Short unique ID you assign."},
            "entry_point": {"type": "string", "description": "Message-handler entry-point function."},
            "file_path": {"type": "string", "description": "Absolute path of the file with the sink."},
            "function_name": {"type": "string", "description": "Function containing the sink."},
            "line_number": {"type": "integer"},
            "trigger_message": {"type": "string", "description": "Protocol message that triggers it."},
            "ie_field": {"type": "string"},
            "missing_validation": {"type": "string", "description": "The check that is absent."},
            "call_chain": {"type": "array", "items": {"type": "string"}},
            "attacker": {"type": "string", "description": "xApp or RAN node."},
            "protocol_path": {"type": "string", "description": "E2AP or E42."},
            "severity": {"type": "string"},
            "description": {"type": "string", "description": "What the issue is and why reachable."},
        },
        "required": ["candidate_id", "entry_point", "file_path", "function_name", "description"],
    },
}

REPORT_COVERAGE_TOOL = {
    "name": "report_coverage",
    "description": (
        "Report which (message, IE) pairs you audited for this pattern. Call ONCE "
        "at the end of your analysis."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "audited": {"type": "array", "items": {"type": "array", "items": {"type": "string"}},
                        "description": "[[message, ie], ...] pairs you examined."},
            "skipped": {"type": "array", "items": {"type": "array", "items": {"type": "string"}},
                        "description": "[[message, ie, reason], ...] pairs you skipped."},
        },
        "required": ["audited"],
    },
}


class DiscoveryAgent(BaseAgent):
    """Applies vulnerability patterns to FlexRIC source via backward analysis."""

    def __init__(self, source_dir: str, catalog: dict | None = None, **kwargs: Any):
        super().__init__(name="discovery", source_dir=source_dir, **kwargs)
        # Generated coverage map (message x IE audit space). Loaded once; falls back
        # to None (entry-points-only) if the catalog has not been generated.
        self.catalog = catalog if catalog is not None else load_catalog()
        self.coverage_reports: list[dict] = []  # one per run(), for aggregation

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

        # Real coverage map from the generated ASN.1 catalog (iFinder-style): the DA
        # is handed the full subscription-flow message x IE audit space and must report
        # which pairs it covered.
        coverage_section = ""
        coverage_instr = ""
        if self.catalog:
            coverage_section = (
                "\n## Coverage Map (message x IE audit space, generated from E2AP/E42 "
                f"ASN.1)\nAudit every (message, IE) pair below for this pattern:\n"
                f"{coverage_map_text(self.catalog)}\n"
            )
            coverage_instr = (
                "\nAlso call `report_coverage` ONCE with the (message, IE) pairs you "
                "audited and skipped for this pattern."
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
{coverage_section}
## Instructions
Apply this detection pattern to the FlexRIC v2.0.0 source code. \
Start by locating code that matches the dangerous operation, then trace \
backward to the entry points. Check whether the required validation exists \
anywhere along the path.{coverage_instr}

## Required Output — call the report tool (do NOT print JSON)
Report EVERY candidate you find by CALLING `report_candidate` (once per finding);
its schema enforces the fields. Do not describe candidates only in prose and do not
print a JSON array — only `report_candidate` calls are recorded. If you find none,
make no `report_candidate` call.

Begin your analysis now. Use the tools to read and search the source code.
"""

        report_tools = [REPORT_CANDIDATE_TOOL]
        if self.catalog:
            report_tools.append(REPORT_COVERAGE_TOOL)

        collected, final_text = self._run_report_loop(
            system_prompt=DISCOVERY_SYSTEM_PROMPT,
            user_message=user_message,
            report_tools=report_tools,
            max_rounds=25,
        )

        if self.catalog:
            self._record_coverage_from_reports(collected, pattern["id"])

        candidates = self._candidates_from_reports(collected, pattern)
        # Robustness fallback (logged): if the model reported nothing via the tool
        # but left a free-text array, salvage it rather than silently losing recall.
        if not candidates:
            salvaged = self._parse_candidates(final_text, pattern)
            if salvaged:
                logger.warning(
                    "Discovery[%s]: no report_candidate calls; salvaged %d from free text",
                    pattern["id"], len(salvaged),
                )
            candidates = salvaged
        return candidates

    def _candidates_from_reports(
        self, collected: list[dict[str, Any]], pattern: dict[str, Any]
    ) -> list[Candidate]:
        """Build Candidate objects from schema-enforced report_candidate calls."""
        candidates: list[Candidate] = []
        for rec in collected:
            if rec.get("tool") != "report_candidate":
                continue
            item = rec.get("input", {})
            candidates.append(Candidate(
                candidate_id=item.get("candidate_id") or str(uuid.uuid4())[:8],
                pattern_id=pattern["id"],
                entry_point=item.get("entry_point", ""),
                file_path=item.get("file_path", ""),
                function_name=item.get("function_name", ""),
                line_number=item.get("line_number"),
                description=item.get("description", ""),
                trigger_message=item.get("trigger_message", ""),
                execution_path=item.get("call_chain", []),
                ie_field=item.get("ie_field", ""),
                missing_validation=item.get("missing_validation", ""),
                severity=item.get("severity", ""),
                attacker=item.get("attacker", ""),
                protocol_path=item.get("protocol_path", ""),
                stage_produced="discovery",
            ))
        return candidates

    def _record_coverage_from_reports(
        self, collected: list[dict[str, Any]], pattern_id: str
    ) -> None:
        """Score coverage from the report_coverage call (if any)."""
        audited: list = []
        for rec in collected:
            if rec.get("tool") == "report_coverage":
                audited = rec.get("input", {}).get("audited", []) or []
                break
        total = len(catalog_audit_pairs(self.catalog))
        audited_set = {
            (a[0], a[1]) for a in audited
            if isinstance(a, (list, tuple)) and len(a) >= 2
        }
        self.coverage_reports.append({
            "pattern_id": pattern_id,
            "audited_pairs": len(audited_set),
            "total_pairs": total,
            "coverage_fraction": round(len(audited_set) / total, 3) if total else 0.0,
        })

    def _record_coverage(self, response_text: str, pattern_id: str) -> None:
        """Extract the agent's coverage report and score it against the catalog."""
        audited: list = []
        m = re.search(r'"coverage"\s*:\s*\{', response_text)
        if m:
            brace = response_text.index("{", m.end() - 1)
            end = _balanced_end(response_text, brace, "{", "}")
            if end != -1:
                try:
                    cov = json.loads(response_text[brace:end])
                    audited = cov.get("audited", []) or []
                except json.JSONDecodeError:
                    pass
        total = len(catalog_audit_pairs(self.catalog))
        audited_set = {(a[0], a[1]) for a in audited if isinstance(a, (list, tuple)) and len(a) >= 2}
        self.coverage_reports.append(
            {
                "pattern_id": pattern_id,
                "audited_pairs": len(audited_set),
                "total_pairs": total,
                "coverage_fraction": round(len(audited_set) / total, 3) if total else 0.0,
            }
        )

    def _parse_candidates(
        self, response_text: str, pattern: dict[str, Any]
    ) -> list[Candidate]:
        """Extract Candidate objects from the agent's JSON response."""
        candidates = []

        # Find the candidates array via brace-balanced parsing so a sibling "coverage"
        # object in the same response can't corrupt a greedy [...] match.
        raw_list = _first_candidate_array(response_text)
        if raw_list:
            for item in raw_list:
                if not isinstance(item, dict):
                    continue
                cid = item.get("candidate_id", str(uuid.uuid4())[:8])
                c = Candidate(
                    candidate_id=cid,
                    pattern_id=pattern["id"],
                    entry_point=item.get("entry_point", ""),
                    file_path=item.get("file_path", ""),
                    function_name=item.get("function_name", ""),
                    line_number=item.get("line_number"),
                    description=item.get("description", ""),
                    trigger_message=item.get("trigger_message", ""),
                    # DA output spec uses "call_chain"; keep execution_path as fallback.
                    execution_path=item.get("call_chain", item.get("execution_path", [])),
                    ie_field=item.get("ie_field", ""),
                    missing_validation=item.get("missing_validation", ""),
                    severity=item.get("severity", ""),
                    attacker=item.get("attacker", ""),
                    protocol_path=item.get("protocol_path", ""),
                    stage_produced="discovery",
                )
                candidates.append(c)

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
