"""Confirmation oracles for the pipeline.

Evidence taxonomy (four valid tiers, one excluded):

  Valid target-side evidence:
    Layer 1 (CrashDetector): target's exit code / signal (e.g. SIGABRT).
    Layer 2 (LogJudge, this module): target's own log text, quoted verbatim.
    Layer 3 (MeasurementOracle): target's protocol responses, captured by the
        PoC via structured @@-delimited markers. The oracle, not the PoC,
        makes the confirmation decision.
    Layer 4 (MINO / NonInterferenceOracle): differential measurement of the
        target's effect on another client's observable stream.

  NOT evidence:
    A test program's own status print ("CONFIRMED", "SUCCESS", etc.) is never
    evidence. Only the target's own behavior counts.

LogJudge implements Layer 2. Two guards make this honest:
  1. The judge must quote a verbatim line from the provided logs as evidence.
  2. ``judge()`` rejects any confirmed=True verdict whose quoted evidence is not
     an actual substring of the logs.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

import anthropic


@dataclass
class OracleVerdict:
    """A single non-crash adjudication over target log text."""

    confirmed: bool
    signal_type: str = "none"  # "crash" | "audit" | "behavior" | "state" | "none"
    evidence: str = ""         # verbatim quoted line from the TARGET logs
    reasoning: str = ""


JUDGE_SYSTEM_PROMPT = """\
You are a strict log adjudicator for a software test harness. You are given a \
candidate defect description and the runtime log text produced by a target process \
after a test program ran against it. Decide ONLY from the log text whether it \
evidences the described effect. You have no tools and must not assume anything that \
is not present in the logs.

Rules:
- Quote a single verbatim line from the provided logs as evidence. If no line \
evidences the effect, set confirmed=false and evidence to an empty string.
- A test program printing its own status (e.g. "CONFIRMED", "SUCCESS", "without \
bound") is NOT evidence; only the TARGET process's own log lines count.
- Prefer confirmed=false whenever the logs are ambiguous or silent.

Output exactly one JSON object and nothing else:
{"confirmed": <bool>, "signal_type": "crash|audit|behavior|state|none", \
"evidence": "<verbatim target log line, or empty>", "reasoning": "<one sentence>"}
"""


class LogJudge:
    """Tool-less single-turn judge over target log text (iFinder-style oracle)."""

    def __init__(self, model: str = "claude-opus-4-5-20251101", max_tokens: int = 1024) -> None:
        self.model = model
        self.max_tokens = max_tokens
        self.client = anthropic.Anthropic()

    def judge(self, *, candidate_description: str, logs: str) -> OracleVerdict:
        """Adjudicate whether ``logs`` evidence the candidate's non-crash effect."""
        if not logs or not logs.strip():
            return OracleVerdict(False, "none", "", "no target logs to judge")

        log_tail = "\n".join(logs.splitlines()[-80:])
        user = (
            f"Candidate defect:\n{candidate_description[:1500]}\n\n"
            f"Target runtime logs (tail):\n----\n{log_tail}\n----\n\n"
            "Return the JSON verdict."
        )
        try:
            resp = self.client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                system=JUDGE_SYSTEM_PROMPT,
                messages=[{"role": "user", "content": user}],
            )
        except Exception as exc:  # noqa: BLE001 - surface any API error as a non-confirmation
            return OracleVerdict(False, "none", "", f"judge error: {exc}")

        text = "".join(b.text for b in resp.content if b.type == "text")
        verdict = self._parse(text)

        # Guard: a confirmed verdict must quote a line that is actually in the logs.
        if verdict.confirmed:
            ev = verdict.evidence.strip()
            if not ev or ev not in logs:
                return OracleVerdict(
                    False,
                    verdict.signal_type,
                    "",
                    "rejected: quoted evidence not found verbatim in target logs",
                )
        return verdict

    @staticmethod
    def _parse(text: str) -> OracleVerdict:
        match = re.search(r"\{[\s\S]*\}", text)
        if not match:
            return OracleVerdict(False, "none", "", "no JSON in judge output")
        try:
            data = json.loads(match.group())
        except json.JSONDecodeError:
            return OracleVerdict(False, "none", "", "unparseable judge JSON")
        return OracleVerdict(
            confirmed=bool(data.get("confirmed", False)),
            signal_type=str(data.get("signal_type", "none")),
            evidence=str(data.get("evidence", "")),
            reasoning=str(data.get("reasoning", "")),
        )
