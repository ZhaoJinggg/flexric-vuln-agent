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

## Output Format — call the report tool, do NOT print JSON

Submit each verdict by CALLING the `report_vetting_verdict` tool exactly once per
candidate (its schema enforces the fields; free-text JSON is not read). After you
have read the handlers for a candidate, call the tool with:
- candidate_id: the original ID
- verdict: "FEASIBLE" or "INFEASIBLE"
- rationale: why, citing the handlers (and directions) you actually read
- rejection_reason: REQUIRED when INFEASIBLE — the specific reason
- prerequisite_messages: ordered setup messages (FEASIBLE candidates only)
- spec_basis: spec section(s)/requirement ID(s) supporting the verdict, if any

Report a verdict for EVERY candidate. A candidate you do not report is treated as
unresolved and excluded — so do not skip any.

## Balanced Decision Rule

Decide FEASIBLE vs INFEASIBLE symmetrically. Your job is to FILTER OUT false \
positives, not to pass everything through: a Vetting stage that never rejects \
anything adds no precision over raw Discovery. After reading BOTH directions of \
every handler on the reachable path, apply this rule.

Mark **INFEASIBLE** (and fill a specific rejection_reason) when ANY of these holds:
  - A prerequisite or prior handler already performs the missing validation \
    (the check lives upstream on the reachable path); OR
  - The dangerous operation is NOT reachable from an attacker-controlled message \
    along a live code path (e.g. the field is populated internally, or the path \
    is gated by an earlier check the attacker cannot satisfy); OR
  - The protocol/codec constrains the field so the attacker cannot drive it to \
    the dangerous value (e.g. a mandatory, strongly-typed IE the decoder rejects \
    before the handler runs); OR
  - For an E42 (no-spec) candidate, there is no concrete attacker-controlled path \
    from an xApp-originated message to the sink — reason from the code, not from \
    a spec.

Mark **FEASIBLE** only when the missing validation is absent across ALL reachable \
handlers (both directions) AND the sink is reachable from an attacker-controlled \
field on a live path. For FEASIBLE candidates, record the ordered prerequisite \
messages the Exploitation Agent must send first.

**Tie-breaker:** if after reading both directions you are still genuinely 50/50, \
prefer INFEASIBLE and state exactly which evidence is missing — an unfiltered \
candidate costs a wasted Exploitation run and inflates the false-positive rate. \
But do NOT reject a candidate whose sink is plainly reachable from an attacker \
message merely because you are unsure: reachability from attacker input is the \
deciding test, and a clearly-reachable missing check stays FEASIBLE.
"""


# Schema-enforced verdict submission (iFinder report-tool pattern via Messages API).
REPORT_VETTING_TOOL = {
    "name": "report_vetting_verdict",
    "description": (
        "Submit the vetting verdict for ONE candidate. Call exactly once per "
        "candidate, after reading both directions of every reachable handler. "
        "FEASIBLE = the missing validation is absent on a live attacker-reachable "
        "path; INFEASIBLE = validated upstream, sink not reachable from attacker "
        "input, or protocol-constrained (then rejection_reason is required)."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "candidate_id": {"type": "string", "description": "The candidate's original ID."},
            "verdict": {"type": "string", "enum": ["FEASIBLE", "INFEASIBLE"]},
            "rationale": {"type": "string",
                          "description": "Why, citing the handlers/directions you read."},
            "rejection_reason": {"type": "string",
                                 "description": "Required when INFEASIBLE."},
            "prerequisite_messages": {"type": "array", "items": {"type": "string"},
                                      "description": "Ordered setup messages (FEASIBLE only)."},
            "spec_basis": {"type": "string",
                           "description": "Spec section(s)/requirement ID(s), if any."},
        },
        "required": ["candidate_id", "verdict", "rationale"],
    },
}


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

        # Vet in small batches (iFinder vets per pattern×target, not all at once):
        # one 28-candidate prompt made the model exhaust its tool-round budget on
        # source reading before it ever reported a verdict. 5/batch stays small
        # enough to finish AND report every candidate.
        batch_size = 5
        all_collected: list[dict[str, Any]] = []
        n = len(candidates)
        for i in range(0, n, batch_size):
            batch = candidates[i : i + batch_size]
            print(f"  Vetting batch {i // batch_size + 1}: "
                  f"candidates {i + 1}-{min(i + batch_size, n)} of {n}")
            collected, _ = self._run_report_loop(
                system_prompt=VETTING_SYSTEM_PROMPT,
                user_message=self._build_vetting_prompt(batch),
                report_tools=[REPORT_VETTING_TOOL],
                max_rounds=20,
            )
            all_collected.extend(collected)

        stats = self._apply_vetting_reports(candidates, all_collected)
        logger.info(
            "Vetting verdicts: %d feasible, %d infeasible, %d unresolved (of %d)",
            stats["feasible"], stats["infeasible"], stats["unresolved"], len(candidates),
        )
        print(
            f"  Vetting verdicts: {stats['feasible']} feasible / "
            f"{stats['infeasible']} infeasible / {stats['unresolved']} unresolved "
            f"(of {len(candidates)})"
        )
        return candidates

    def _build_vetting_prompt(self, candidates: list[Candidate]) -> str:
        """Build the vetting user prompt for one batch of candidates."""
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
Submit each verdict by calling `report_vetting_verdict` (once per candidate). Do
NOT print a JSON array — only tool calls are recorded.
"""
        return user_message

    def _apply_vetting_reports(
        self, candidates: list[Candidate], collected: list[dict[str, Any]]
    ) -> dict[str, int]:
        """Map schema-enforced verdicts from ``report_vetting_verdict`` calls onto
        candidates. FAIL-CLOSED: a candidate with no reported verdict is left
        UNRESOLVED (``feasible=None``) and excluded downstream, never passed through.
        Returns {"feasible", "infeasible", "unresolved"} counts.
        """
        by_id: dict[str, dict] = {}
        for rec in collected:
            if rec.get("tool") == "report_vetting_verdict":
                inp = rec.get("input", {})
                cid = inp.get("candidate_id")
                if cid:
                    by_id[cid] = inp  # last report wins

        for c in candidates:
            inp = by_id.get(c.candidate_id)
            if inp is None:
                c.feasible = None
                c.vetting_rationale = (
                    "UNRESOLVED: no vetting verdict was reported for this candidate; "
                    "excluded from the feasible set pending re-vet (fail-closed)."
                )
                continue
            verdict = str(inp.get("verdict", "")).strip().upper()
            c.feasible = True if verdict == "FEASIBLE" else (
                False if verdict == "INFEASIBLE" else None
            )
            rationale = inp.get("rationale", "")
            if c.feasible is False and inp.get("rejection_reason"):
                rationale += f"\n[Rejected: {inp['rejection_reason']}]"
            if inp.get("spec_basis"):
                rationale += f"\n[Spec basis: {inp['spec_basis']}]"
            if c.feasible is None:
                rationale += "\n[UNRESOLVED: unrecognized verdict — fail-closed]"
            c.vetting_rationale = rationale

        stats = {"feasible": 0, "infeasible": 0, "unresolved": 0}
        for c in candidates:
            if c.feasible is True:
                stats["feasible"] += 1
            elif c.feasible is False:
                stats["infeasible"] += 1
            else:
                stats["unresolved"] += 1
        return stats

    def _apply_vetting_results(
        self, candidates: list[Candidate], response_text: str
    ) -> dict[str, int]:
        """Parse the vetting response and update candidate feasibility.

        FAIL-CLOSED: a candidate the model did not clearly rule on (no record,
        or an unrecognized verdict) is left UNRESOLVED (``feasible=None``) and so
        is excluded from the feasible set downstream, rather than silently passed
        through as feasible. The verdict is taken from the ``verdict`` enum first
        (FEASIBLE/INFEASIBLE), falling back to a boolean ``feasible`` field.
        Returns {"feasible", "infeasible", "unresolved"} counts.
        """
        import re

        def _coerce(rec: dict) -> bool | None:
            verdict = str(rec.get("verdict", "")).strip().upper()
            if verdict == "FEASIBLE":
                return True
            if verdict == "INFEASIBLE":
                return False
            f = rec.get("feasible", None)
            return f if isinstance(f, bool) else None

        result_map: dict[str, dict] = {}
        json_match = re.search(r"\[[\s\S]*\]", response_text)
        if json_match:
            try:
                parsed = json.loads(json_match.group())
                for rec in parsed if isinstance(parsed, list) else []:
                    if isinstance(rec, dict) and "candidate_id" in rec:
                        result_map[rec["candidate_id"]] = rec
            except json.JSONDecodeError:
                result_map = {}

        for c in candidates:
            rec = result_map.get(c.candidate_id)
            if rec is None:
                # Fail-closed: no parsable verdict -> leave unresolved, do not pass.
                c.feasible = None
                c.vetting_rationale = (
                    "UNRESOLVED: no parsable vetting verdict for this candidate; "
                    "excluded from the feasible set pending re-vet (fail-closed)."
                )
                continue
            c.feasible = _coerce(rec)
            rationale = rec.get("rationale", "")
            if c.feasible is False and rec.get("rejection_reason"):
                rationale += f"\n[Rejected: {rec['rejection_reason']}]"
            spec_basis = rec.get("spec_basis", "")
            if spec_basis:
                rationale += f"\n[Spec basis: {spec_basis}]"
            if c.feasible is None:
                rationale += "\n[UNRESOLVED: verdict missing/unrecognized — fail-closed]"
            c.vetting_rationale = rationale

        stats = {"feasible": 0, "infeasible": 0, "unresolved": 0}
        for c in candidates:
            if c.feasible is True:
                stats["feasible"] += 1
            elif c.feasible is False:
                stats["infeasible"] += 1
            else:
                stats["unresolved"] += 1
        return stats
