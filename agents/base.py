"""Base agent class providing shared LLM interaction and tool-use logic."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import anthropic


# Per-model ($/1M input, $/1M output). Keep in sync with the pricing table.
# haiku-5-5 is ~20x cheaper than the old flat $2/$10 estimate, which caused large
# cost overestimates on haiku runs.
MODEL_PRICING: dict[str, tuple[float, float]] = {
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-sonnet-5-5": (2.0, 10.0),
    "claude-opus-4-8": (5.0, 25.0),
    "claude-opus-4-5-20251101": (5.0, 25.0),  # Opus 4.x family rate
    "claude-opus-5-5": (4.0, 20.0),
}
_DEFAULT_PRICING = (2.0, 10.0)  # fall back to Sonnet-ish rates for unknown models


@dataclass
class TokenUsage:
    """Tracks cumulative token usage and cost."""

    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0    # cached prefix reused (~0.1x input price)
    cache_write_tokens: int = 0   # cache written this call (~1.25x input price)
    calls: int = 0
    model: str = ""  # set by the agent so cost uses the right per-model rate

    @property
    def total_tokens(self) -> int:
        return (self.input_tokens + self.output_tokens
                + self.cache_read_tokens + self.cache_write_tokens)

    @property
    def estimated_cost_usd(self) -> float:
        in_rate, out_rate = MODEL_PRICING.get(self.model, _DEFAULT_PRICING)
        return (
            self.input_tokens * in_rate
            + self.cache_write_tokens * in_rate * 1.25
            + self.cache_read_tokens * in_rate * 0.1
            + self.output_tokens * out_rate
        ) / 1_000_000

    def record(self, response: anthropic.types.Message) -> None:
        u = response.usage
        self.input_tokens += u.input_tokens
        self.output_tokens += u.output_tokens
        self.cache_read_tokens += getattr(u, "cache_read_input_tokens", 0) or 0
        self.cache_write_tokens += getattr(u, "cache_creation_input_tokens", 0) or 0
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
        model: str = "claude-opus-4-5-20251101",
        max_tokens: int = 8192,
        source_dir: str = "",
    ):
        self.name = name
        self.model = model
        self.max_tokens = max_tokens
        self.source_dir = source_dir
        self.client = anthropic.Anthropic()
        self.usage = TokenUsage(model=model)
        self._tools = TOOL_DEFINITIONS
        self._tool_dispatch = TOOL_DISPATCH

    def _cached_create(
        self,
        system_prompt: str,
        tools: list[dict[str, Any]],
        messages: list[dict[str, Any]],
    ) -> "anthropic.types.Message":
        """`messages.create` with prompt-caching breakpoints.

        Caches the stable prefix (system + tools) and the growing conversation prefix
        so each tool-loop round re-reads prior source dumps from cache (~10% cost)
        instead of paying full input price every round. Up to 4 breakpoints; we use
        two: one on the system prompt (covers tools+system), one on the last message.
        """
        cc = {"type": "ephemeral"}
        system_param = [{"type": "text", "text": system_prompt, "cache_control": cc}]

        # Request-time copy with cache_control on the last message's last block
        # (do not mutate the caller's persistent messages list).
        msgs = list(messages)
        if msgs:
            last = dict(msgs[-1])
            content = last.get("content")
            if isinstance(content, str):
                last["content"] = [{"type": "text", "text": content, "cache_control": cc}]
                msgs[-1] = last
            elif isinstance(content, list) and content and isinstance(content[-1], dict):
                nc = list(content)
                nc[-1] = {**nc[-1], "cache_control": cc}
                last["content"] = nc
                msgs[-1] = last

        return self.client.messages.create(
            model=self.model,
            max_tokens=self.max_tokens,
            system=system_param,
            tools=tools,
            messages=msgs,
        )

    def _run_tool_loop(
        self,
        system_prompt: str,
        user_message: str,
        max_rounds: int = 20,
    ) -> str:
        """Run an agentic tool-use loop and return the final text response."""
        messages: list[dict[str, Any]] = [{"role": "user", "content": user_message}]

        for _ in range(max_rounds):
            response = self._cached_create(system_prompt, self._tools, messages)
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

    def _run_report_loop(
        self,
        system_prompt: str,
        user_message: str,
        report_tools: list[dict[str, Any]],
        max_rounds: int = 20,
    ) -> tuple[list[dict[str, Any]], str]:
        """Agentic loop where the model submits results by CALLING schema-enforced
        report tool(s) instead of printing free-text JSON (iFinder's report-tool
        pattern, via the raw Messages API).

        The read-only exploration tools stay available; whenever the model calls
        one of ``report_tools`` its ``input`` (validated against the tool's
        ``input_schema`` by the API) is captured verbatim. Returns
        ``(collected, final_text)`` where ``collected`` is the list of
        ``{"tool": name, "input": {...}}`` reports in call order. An empty list
        means the model reported nothing — callers treat that as unresolved
        (fail-closed), never as an implicit pass.
        """
        tools = list(self._tools) + list(report_tools)
        report_names = {t["name"] for t in report_tools}
        collected: list[dict[str, Any]] = []
        messages: list[dict[str, Any]] = [{"role": "user", "content": user_message}]
        final_text = ""

        for _ in range(max_rounds):
            response = self._cached_create(system_prompt, tools, messages)
            self.usage.record(response)

            if response.stop_reason == "refusal":
                print("    [WARNING] Model refused to respond (stop_reason=refusal)")
                return collected, "[Model declined]"

            tool_use_blocks = [b for b in response.content if b.type == "tool_use"]
            text_blocks = [b.text for b in response.content if b.type == "text"]
            if text_blocks:
                final_text = "\n".join(text_blocks)

            if not tool_use_blocks:
                break  # model finished

            tool_results = []
            for tb in tool_use_blocks:
                if tb.name in report_names:
                    collected.append({"tool": tb.name, "input": dict(tb.input)})
                    result_text = "recorded"
                else:
                    fn = self._tool_dispatch.get(tb.name)
                    if fn is None:
                        result_text = f"[ERROR] Unknown tool: {tb.name}"
                    else:
                        try:
                            result_text = fn(tb.input)
                        except Exception as exc:  # noqa: BLE001
                            result_text = f"[ERROR] {exc}"
                tool_results.append(
                    {"type": "tool_result", "tool_use_id": tb.id, "content": result_text}
                )

            messages.append({"role": "assistant", "content": response.content})
            messages.append({"role": "user", "content": tool_results})

        return collected, final_text

    def _continue_tool_loop(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        max_rounds: int = 12,
    ) -> str:
        """Run the tool-use loop over an EXISTING ``messages`` list, mutating it in
        place so a multi-round refinement keeps its full conversation history
        (iFinder ``MultiTurnSession`` semantics via the raw Messages API). The
        caller appends the new user turn before calling. Returns the final text.
        """
        for _ in range(max_rounds):
            response = self._cached_create(system_prompt, self._tools, messages)
            self.usage.record(response)

            if response.stop_reason == "refusal":
                messages.append({"role": "assistant", "content": response.content})
                return "[Model declined]"

            tool_use_blocks = [b for b in response.content if b.type == "tool_use"]
            text_blocks = [b.text for b in response.content if b.type == "text"]

            messages.append({"role": "assistant", "content": response.content})
            if not tool_use_blocks:
                return "\n".join(text_blocks)

            tool_results = []
            for tb in tool_use_blocks:
                fn = self._tool_dispatch.get(tb.name)
                if fn is None:
                    result_text = f"[ERROR] Unknown tool: {tb.name}"
                else:
                    try:
                        result_text = fn(tb.input)
                    except Exception as exc:  # noqa: BLE001
                        result_text = f"[ERROR] {exc}"
                tool_results.append(
                    {"type": "tool_result", "tool_use_id": tb.id, "content": result_text}
                )
            messages.append({"role": "user", "content": tool_results})

        return "[Agent reached maximum tool-use rounds without finishing]"
