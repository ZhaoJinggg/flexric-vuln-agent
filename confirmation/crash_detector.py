"""Layer 1 confirmation: crash detection via exit codes and log patterns."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass
class CrashResult:
    """Result of crash detection analysis."""

    crashed: bool
    signal: str | None = None
    assertion_text: str | None = None
    crash_location: str | None = None
    evidence_lines: list[str] | None = None

    @property
    def summary(self) -> str:
        if not self.crashed:
            return "No crash detected"
        parts = ["CRASH DETECTED"]
        if self.signal:
            parts.append(f"Signal: {self.signal}")
        if self.assertion_text:
            parts.append(f"Assertion: {self.assertion_text}")
        if self.crash_location:
            parts.append(f"Location: {self.crash_location}")
        return "; ".join(parts)


# Patterns that indicate a crash in FlexRIC Debug builds
CRASH_PATTERNS = [
    # Signal-based crashes
    (r"SIG(ABRT|SEGV|BUS|FPE|ILL)", "signal"),
    (r"signal\s+(\d+)", "signal_num"),
    # Assertion failures (FlexRIC Debug build)
    (r"Assertion\s+[`'](.+?)[`']\s+failed", "assertion"),
    (r"assert\s*\(\s*(.+?)\s*\)\s*failed", "assertion"),
    (r"__assert_fail", "assertion"),
    # Core dump indicators
    (r"core\s+dumped", "core_dump"),
    (r"Segmentation fault", "segfault"),
    (r"Aborted", "abort"),
    # FlexRIC-specific crash patterns
    (r"nearRT-RIC.*exited", "process_exit"),
    (r"flexric.*killed", "process_killed"),
]

# Exit codes that indicate crashes
CRASH_EXIT_CODES = {
    -6: "SIGABRT",
    -11: "SIGSEGV",
    -7: "SIGBUS",
    -8: "SIGFPE",
    134: "SIGABRT (128+6)",
    139: "SIGSEGV (128+11)",
}


class CrashDetector:
    """Detects crashes from process exit codes and log content."""

    def __init__(self) -> None:
        self._patterns = [
            (re.compile(pat, re.IGNORECASE), label)
            for pat, label in CRASH_PATTERNS
        ]

    def check_exit_code(self, exit_code: int) -> CrashResult:
        """Check whether a process exit code indicates a crash."""
        if exit_code in CRASH_EXIT_CODES:
            return CrashResult(
                crashed=True,
                signal=CRASH_EXIT_CODES[exit_code],
            )
        if exit_code < 0:
            return CrashResult(
                crashed=True,
                signal=f"Signal {-exit_code}",
            )
        if exit_code > 128:
            sig = exit_code - 128
            return CrashResult(
                crashed=True,
                signal=f"Signal {sig} (exit code {exit_code})",
            )
        return CrashResult(crashed=False)

    def check_logs(self, log_text: str) -> CrashResult:
        """Scan log text for crash indicators."""
        evidence: list[str] = []
        signal = None
        assertion = None
        location = None

        for line in log_text.splitlines():
            for pattern, label in self._patterns:
                match = pattern.search(line)
                if match:
                    evidence.append(line.strip())
                    if label == "signal":
                        signal = match.group(0)
                    elif label == "signal_num":
                        signal = f"Signal {match.group(1)}"
                    elif label == "assertion":
                        assertion = match.group(1) if match.lastindex else line.strip()
                        loc_match = re.search(
                            r"([\w.\-]+\.c):(\d+):\s*\w+:\s*[Aa]ssertion", line
                        )
                        if loc_match and location is None:
                            location = f"{loc_match.group(1)}:{loc_match.group(2)}"
                    elif label in ("segfault", "abort"):
                        signal = label.upper()

        if evidence:
            return CrashResult(
                crashed=True,
                signal=signal,
                assertion_text=assertion,
                crash_location=location,
                evidence_lines=evidence,
            )
        return CrashResult(crashed=False)

    def check(self, exit_code: int | None, log_text: str) -> CrashResult:
        """Combined crash check: exit code + log analysis.

        Args:
            exit_code: Process exit code (None if still running).
            log_text: Combined stdout+stderr log text.

        Returns:
            CrashResult with crash determination.
        """
        # Check exit code first (most reliable)
        if exit_code is not None:
            code_result = self.check_exit_code(exit_code)
            if code_result.crashed:
                # Enhance with log evidence
                log_result = self.check_logs(log_text)
                if log_result.assertion_text:
                    code_result.assertion_text = log_result.assertion_text
                if log_result.crash_location:
                    code_result.crash_location = log_result.crash_location
                if log_result.evidence_lines:
                    code_result.evidence_lines = log_result.evidence_lines
                return code_result

        # Fall back to log analysis
        return self.check_logs(log_text)
