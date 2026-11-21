"""Base agent class providing shared LLM interaction and tool-use logic."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import anthropic


@dataclass
class TokenUsage:
    """Tracks cumulative token usage and cost."""

    input_tokens: int = 0
    output_tokens: int = 0
    calls: int = 0

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens

    @property
    def estimated_cost_usd(self) -> float:
        # APPROXIMATE only, assuming Sonnet-5.5 rates ($2/1M in, $10/1M out). The
        # exploitation stage runs a different model (Opus 4.8), so treat this as a
        # rough order-of-magnitude figure, not an exact bill.
        return (self.input_tokens * 2.0 + self.output_tokens * 10.0) / 1_000_000

    def record(self, response: anthropic.types.Message) -> None:
        self.input_tokens += response.usage.input_tokens
        self.output_tokens += response.usage.output_tokens
        self.calls += 1


@dataclass
class Candidate:
    """A vulnerability candidate produced by an agent stage."""

    candidate_id: str
    pattern_id: str
    entry_point: str
    file_path: str
    function_name: str
    line_number: int | None = None
    description: str = ""
    trigger_message: str = ""  # protocol message the candidate is triggered by
    execution_path: list[str] = field(default_factory=list)
    ie_field: str = ""
    missing_validation: str = ""
    severity: str = ""
    attacker: str = ""
    protocol_path: str = ""
    # Filled by vetting
    feasible: bool | None = None
    vetting_rationale: str = ""
    # Filled by exploitation
    confirmed: bool | None = None
    verdict_type: str = ""  # "crash" | "state_change" | "not_confirmed"
    poc_description: str = ""
    log_evidence: str = ""
    # Filled by the per-candidate refine loop
    attempts: int = 0
    exact_path: bool = False  # crash/evidence maps to THIS candidate's own site
    crash_site: str = ""      # OBSERVED assert site from the RIC log, e.g. "foo.c:123"
    refinements: list[str] = field(default_factory=list)
    # Metadata
    matched_cve: str | None = None
    stage_produced: str = ""  # "discovery" | "vetting" | "exploitation"


# --- File-system tools available to agents ---

def tool_read_file(path: str, start_line: int = 1, end_line: int | None = None) -> str:
    """Read a source file, optionally a line range."""
    p = Path(path)
    if not p.exists():
        return f"[ERROR] File not found: {path}"
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    if end_line is not None:
        lines = lines[start_line - 1 : end_line]
    else:
        lines = lines[start_line - 1 :]
    # Limit to prevent context overflow
    if len(lines) > 500:
        lines = lines[:500]
        lines.append("[... truncated at 500 lines ...]")
    numbered = [f"{start_line + i}\t{line}" for i, line in enumerate(lines)]
    return "\n".join(numbered)


def tool_grep(pattern: str, directory: str, file_glob: str = "*.c") -> str:
    """Search for a regex pattern in source files. Returns matching lines."""
    import re
    import fnmatch

    results: list[str] = []
    d = Path(directory)
    if not d.exists():
        return f"[ERROR] Directory not found: {directory}"
    for fpath in sorted(d.rglob("*")):
        if not fpath.is_file():
            continue
        if not fnmatch.fnmatch(fpath.name, file_glob):
            continue
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if re.search(pattern, line):
                rel = fpath.relative_to(d)
                results.append(f"{rel}:{i}: {line.strip()}")
                if len(results) >= 100:
                    results.append("[... truncated at 100 matches ...]")
                    return "\n".join(results)
    if not results:
        return "[No matches found]"
    return "\n".join(results)


def tool_glob_files(directory: str, pattern: str = "**/*.c") -> str:
    """List files matching a glob pattern."""
    d = Path(directory)
    if not d.exists():
        return f"[ERROR] Directory not found: {directory}"
    matches = sorted(d.glob(pattern))
    if not matches:
        return "[No files matched]"
    lines = [str(m.relative_to(d)) for m in matches[:200]]
    return "\n".join(lines)


# Tool definitions for Claude's tool-use API
TOOL_DEFINITIONS = [
    {
        "name": "read_file",
        "description": (
            "Read the contents of a source file. Returns numbered lines. "
            "Use start_line and end_line to read specific ranges."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Absolute path to the file to read.",
                },
                "start_line": {
                    "type": "integer",
                    "description": "First line to read (1-based). Default 1.",
                    "default": 1,
                },
                "end_line": {
                    "type": "integer",
                    "description": "Last line to read (inclusive). Omit to read to end.",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "grep",
        "description": (
            "Search for a regex pattern in source files under a directory. "
            "Returns matching lines with file paths and line numbers."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "Regex pattern to search for.",
                },
                "directory": {
                    "type": "string",
                    "description": "Directory to search in.",
                },
                "file_glob": {
                    "type": "string",
                    "description": "File name glob pattern (e.g., '*.c', '*.h'). Default '*.c'.",
                    "default": "*.c",
                },
            },
            "required": ["pattern", "directory"],
        },
    },
    {
        "name": "glob_files",
        "description": "List files matching a glob pattern under a directory.",
        "input_schema": {
            "type": "object",
            "properties": {
                "directory": {
                    "type": "string",
                    "description": "Directory to search in.",
                },
                "pattern": {
                    "type": "string",
                    "description": "Glob pattern (e.g., '**/*.c'). Default '**/*.c'.",
                    "default": "**/*.c",
                },
            },
            "required": ["directory"],
        },
    },
]

TOOL_DISPATCH = {
    "read_file": lambda inp: tool_read_file(
        inp["path"], inp.get("start_line", 1), inp.get("end_line")
    ),
    "grep": lambda inp: tool_grep(
        inp["pattern"], inp["directory"], inp.get("file_glob", "*.c")
    ),
    "glob_files": lambda inp: tool_glob_files(
        inp["directory"], inp.get("pattern", "**/*.c")
    ),
}


class BaseAgent:
    """Base class for pipeline agents with LLM tool-use loop."""

    def __init__(
        self,
        name: str,
        model: str = "claude-sonnet-5-5",
        max_tokens: int = 8192,
        source_dir: str = "",
    ):
        self.name = name
        self.model = model
        self.max_tokens = max_tokens
        self.source_dir = source_dir
        self.client = anthropic.Anthropic()
        self.usage = TokenUsage()
        self._tools = TOOL_DEFINITIONS
        self._tool_dispatch = TOOL_DISPATCH

    def _run_tool_loop(
        self,
        system_prompt: str,
        user_message: str,
        max_rounds: int = 20,
    ) -> str:
        """Run an agentic tool-use loop and return the final text response."""
        messages: list[dict[str, Any]] = [{"role": "user", "content": user_message}]

        for _ in range(max_rounds):
            response = self.client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                system=system_prompt,
                tools=self._tools,
                messages=messages,
            )
            self.usage.record(response)

            if response.stop_reason == "refusal":
                print(f"    [WARNING] Model refused to respond (stop_reason=refusal)")
                return "[Model declined to analyze this candidate]"

            # Check if the model wants to use tools
            tool_use_blocks = [
                b for b in response.content if b.type == "tool_use"
            ]
            text_blocks = [
                b.text for b in response.content if b.type == "text"
            ]

            if not tool_use_blocks:
                # No more tool calls -- return the text
                return "\n".join(text_blocks)

            # Execute each tool call and build the tool_result message
            assistant_content = response.content
            tool_results = []
            for tb in tool_use_blocks:
                fn = self._tool_dispatch.get(tb.name)
                if fn is None:
                    result_text = f"[ERROR] Unknown tool: {tb.name}"
                else:
                    try:
                        result_text = fn(tb.input)
                    except Exception as exc:
                        result_text = f"[ERROR] {exc}"
                tool_results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": tb.id,
                        "content": result_text,
                    }
                )

            messages.append({"role": "assistant", "content": assistant_content})
            messages.append({"role": "user", "content": tool_results})

        # Budget exhausted
        return "[Agent reached maximum tool-use rounds without finishing]"
