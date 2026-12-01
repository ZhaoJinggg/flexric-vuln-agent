"""Testbed runner: start/stop FlexRIC processes and execute PoCs in WSL.

Uses a shell script inside WSL for process management (backgrounding
doesn't work reliably when WSL bash has piped stdin).
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class TestbedResult:
    """Full result of a PoC execution against the testbed."""
    poc_compiled: bool = False
    poc_compile_error: str = ""
    poc_ran: bool = False
    poc_exit_code: int | None = None
    poc_stdout: str = ""
    poc_stderr: str = ""
    ric_exit_code: int | None = None
    # Exit status the RIC returned when we stopped it AFTER it survived PoC handling.
    # A fatal signal here (other than our own SIGTERM) is a teardown-only crash — the PoC
    # planted a desync that aborts on shutdown rather than during message handling.
    ric_teardown_exit_code: int | None = None
    ric_stdout: str = ""
    ric_stderr: str = ""
    agent_exit_code: int | None = None
    agent_stdout: str = ""
    agent_stderr: str = ""
    executed: bool = False
    error: str = ""


# Paths inside WSL
FLEXRIC_SRC = "/home/jacob/src/flexric"
FLEXRIC_BUILD = f"{FLEXRIC_SRC}/build"
RIC_BIN = f"{FLEXRIC_BUILD}/examples/ric/nearRT-RIC"
AGENT_BIN = f"{FLEXRIC_BUILD}/examples/emulator/agent/emu_agent_gnb"
POC_BUILD_DIR = "/tmp/flexric_poc"
ASN_INCLUDE = f"{FLEXRIC_SRC}/src/lib/e2ap/v2_03/ie/asn"
NEAR_RIC_LIB = f"{FLEXRIC_BUILD}/src/ric/libnear_ric.a"

# The runner script installed in WSL
RUNNER_SCRIPT = "/tmp/flexric_testbed_runner.sh"

RUNNER_SCRIPT_CONTENT = r"""#!/bin/bash
# FlexRIC testbed runner - manages RIC + agent + PoC lifecycle.
# Usage: flexric_testbed_runner.sh <poc_binary> [need_agent: 0|1] [poc_timeout: seconds]
POC_BIN="${1:?usage: $0 <poc_binary> [need_agent] [timeout]}"
NEED_AGENT="${2:-0}"
POC_TIMEOUT="${3:-15}"
FLEXRIC_DIR="/home/jacob/src/flexric"
RIC_BIN="$FLEXRIC_DIR/build/examples/ric/nearRT-RIC"
AGENT_BIN="$FLEXRIC_DIR/build/examples/emulator/agent/emu_agent_gnb"

cd "$FLEXRIC_DIR"

# Start RIC
$RIC_BIN > /tmp/ric_out.log 2>&1 &
RIC_PID=$!
sleep 3

if ! kill -0 $RIC_PID 2>/dev/null; then
    echo "@@RIC_FAILED@@"
    echo "@@RIC_LOG@@"
    cat /tmp/ric_out.log 2>/dev/null
    echo "@@END@@"
    exit 1
fi
echo "@@RIC_RUNNING@@"

# Start agent if needed
AGENT_PID=""
if [ "$NEED_AGENT" = "1" ]; then
    $AGENT_BIN > /tmp/agent_out.log 2>&1 &
    AGENT_PID=$!
    sleep 3
    if ! kill -0 $AGENT_PID 2>/dev/null; then
        echo "@@AGENT_FAILED@@"
    else
        echo "@@AGENT_RUNNING@@"
    fi
fi

# Run PoC
echo "@@POC_START@@"
timeout "$POC_TIMEOUT" "$POC_BIN" > /tmp/poc_out.log 2>&1
POC_RC=$?
echo "@@POC_RC=$POC_RC@@"

echo "@@POC_OUTPUT@@"
cat /tmp/poc_out.log 2>/dev/null
echo "@@POC_OUTPUT_END@@"

sleep 2

# Check RIC status
if kill -0 $RIC_PID 2>/dev/null; then
    echo "@@RIC_ALIVE@@"
    # RIC survived PoC handling. Stop it and capture the REAL exit from wait: if the
    # teardown path aborts (SIGABRT -> 134) that is a teardown-only crash; our own
    # SIGTERM gives 143 (clean). RIC_EXIT stays 0 to mean "survived handling".
    kill $RIC_PID 2>/dev/null
    RIC_TD_RC=0
    wait $RIC_PID 2>/dev/null || RIC_TD_RC=$?
    echo "@@RIC_TEARDOWN_EXIT=$RIC_TD_RC@@"
    echo "@@RIC_EXIT=0@@"
else
    wait $RIC_PID 2>/dev/null
    RIC_RC=$?
    echo "@@RIC_CRASHED@@"
    echo "@@RIC_EXIT=$RIC_RC@@"
fi

# Check agent
if [ -n "$AGENT_PID" ]; then
    if kill -0 $AGENT_PID 2>/dev/null; then
        echo "@@AGENT_ALIVE@@"
        kill $AGENT_PID 2>/dev/null
        wait $AGENT_PID 2>/dev/null || true
    else
        wait $AGENT_PID 2>/dev/null
        AGENT_RC=$?
        echo "@@AGENT_CRASHED@@"
        echo "@@AGENT_EXIT=$AGENT_RC@@"
    fi
fi

echo "@@RIC_LOG@@"
cat /tmp/ric_out.log 2>/dev/null | tail -50
echo "@@RIC_LOG_END@@"
echo "@@AGENT_LOG@@"
cat /tmp/agent_out.log 2>/dev/null | tail -30
echo "@@AGENT_LOG_END@@"
echo "@@DONE@@"
"""


import platform

_ON_LINUX = platform.system() == "Linux"


def _wsl_run(cmd: str, timeout: int = 60) -> subprocess.CompletedProcess:
    """Run a shell command against the FlexRIC host. When already on Linux (the
    pipeline running inside WSL), run bash directly; on Windows, bridge via wsl.exe."""
    full_cmd = ["bash", "-c", cmd] if _ON_LINUX else ["wsl", "-d", "Ubuntu-22.04", "--", "bash", "-c", cmd]
    return subprocess.run(
        full_cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def _wsl_write_file(wsl_path: str, content: str, timeout: int = 15) -> subprocess.CompletedProcess:
    """Write content to a file on the FlexRIC host."""
    if _ON_LINUX:
        # Running inside WSL: write directly to the local filesystem.
        with open(wsl_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        return subprocess.CompletedProcess(args=["write"], returncode=0, stdout="", stderr="")
    import tempfile
    with tempfile.NamedTemporaryFile(mode="wb", suffix=".tmp", delete=False) as f:
        f.write(content.encode("utf-8"))
        tmp_path = f.name
    try:
        wsl_tmp = tmp_path.replace("\\", "/")
        wsl_tmp = f"/mnt/{wsl_tmp[0].lower()}{wsl_tmp[2:]}"
        result = _wsl_run(
            f"cp '{wsl_tmp}' '{wsl_path}' && sed -i 's/\\r$//' '{wsl_path}'",
            timeout=timeout,
        )
        return result
    finally:
        os.unlink(tmp_path)


def _install_runner_script() -> None:
    """Install the testbed runner script in WSL."""
    _wsl_write_file(RUNNER_SCRIPT, RUNNER_SCRIPT_CONTENT)
    _wsl_run(f"chmod +x {RUNNER_SCRIPT}", timeout=5)


def _parse_runner_output(output: str) -> dict[str, Any]:
    """Parse structured markers from the runner script output."""
    result: dict[str, Any] = {}

    if "@@RIC_FAILED@@" in output:
        result["ric_started"] = False
    if "@@RIC_RUNNING@@" in output:
        result["ric_started"] = True

    if "@@AGENT_RUNNING@@" in output:
        result["agent_started"] = True
    if "@@AGENT_FAILED@@" in output:
        result["agent_started"] = False

    if "@@RIC_ALIVE@@" in output:
        result["ric_alive"] = True
    if "@@RIC_CRASHED@@" in output:
        result["ric_alive"] = False

    if "@@AGENT_ALIVE@@" in output:
        result["agent_alive"] = True
    if "@@AGENT_CRASHED@@" in output:
        result["agent_alive"] = False

    # Extract exit codes
    m = re.search(r"@@POC_RC=(\d+)@@", output)
    if m:
        result["poc_exit_code"] = int(m.group(1))

    m = re.search(r"@@RIC_EXIT=(\d+)@@", output)
    if m:
        result["ric_exit_code"] = int(m.group(1))

    m = re.search(r"@@RIC_TEARDOWN_EXIT=(\d+)@@", output)
    if m:
        result["ric_teardown_exit_code"] = int(m.group(1))

    m = re.search(r"@@AGENT_EXIT=(\d+)@@", output)
    if m:
        result["agent_exit_code"] = int(m.group(1))

    # Extract logs
    m = re.search(r"@@POC_OUTPUT@@\n?(.*?)@@POC_OUTPUT_END@@", output, re.DOTALL)
    if m:
        result["poc_output"] = m.group(1).strip()

    m = re.search(r"@@RIC_LOG@@\n?(.*?)@@RIC_LOG_END@@", output, re.DOTALL)
    if m:
        result["ric_log"] = m.group(1).strip()

    m = re.search(r"@@AGENT_LOG@@\n?(.*?)@@AGENT_LOG_END@@", output, re.DOTALL)
    if m:
        result["agent_log"] = m.group(1).strip()

    return result


class TestbedRunner:
    """Manages FlexRIC testbed lifecycle and PoC execution."""

    def __init__(
        self,
        flexric_src: str = FLEXRIC_SRC,
        poc_timeout: int = 15,
    ):
        self.flexric_src = flexric_src
        self.poc_timeout = poc_timeout
        _install_runner_script()
        _wsl_run(f"mkdir -p {POC_BUILD_DIR}", timeout=5)

    def compile_poc(
        self,
        c_source: str,
        poc_name: str = "poc",
        needs_asn: bool = False,
    ) -> tuple[bool, str, str]:
        """Compile a C PoC program in WSL.

        Args:
            c_source: C source code string
            poc_name: Name for the output binary
            needs_asn: Whether the PoC uses FlexRIC's ASN.1 structures

        Returns:
            (success, wsl_binary_path, error_message)
        """
        wsl_src = f"{POC_BUILD_DIR}/{poc_name}.c"
        wsl_obj = f"{POC_BUILD_DIR}/{poc_name}.o"
        wsl_bin = f"{POC_BUILD_DIR}/{poc_name}"

        # Write source
        result = _wsl_write_file(wsl_src, c_source)
        if result.returncode != 0:
            return False, "", f"Write failed: {result.stderr}"

        if needs_asn:
            # Two-step: compile to .o then link against libnear_ric.a
            compile_cmd = (
                f"gcc-10 -g -O0 -c -I{ASN_INCLUDE} "
                f"{wsl_src} -o {wsl_obj} 2>&1"
            )
            r1 = _wsl_run(compile_cmd, timeout=30)
            if r1.returncode != 0:
                return False, "", f"Compile: {r1.stdout}{r1.stderr}"

            link_cmd = (
                f"gcc-10 -g -O0 {wsl_obj} {NEAR_RIC_LIB} "
                f"-lsctp -lpthread -ldl -lm -o {wsl_bin} 2>&1"
            )
            r2 = _wsl_run(link_cmd, timeout=30)
            if r2.returncode != 0:
                return False, "", f"Link: {r2.stdout}{r2.stderr}"
        else:
            compile_cmd = (
                f"gcc-10 -g -O0 {wsl_src} -o {wsl_bin} -lsctp 2>&1"
            )
            r = _wsl_run(compile_cmd, timeout=30)
            if r.returncode != 0:
                return False, "", f"Compile: {r.stdout}{r.stderr}"

        return True, wsl_bin, ""

    def run_poc(
        self,
        poc_binary: str,
        need_agent: bool = False,
    ) -> TestbedResult:
        """Run a compiled PoC against the testbed.

        Starts RIC (and optionally agent), runs the PoC, collects all
        output and exit codes.
        """
        result = TestbedResult()
        result.poc_compiled = True

        # Clean up lingering processes (use a script to avoid killing our own bash)
        cleanup_script = (
            "for p in $(pgrep -x nearRT-RIC); do kill -9 $p 2>/dev/null; done; "
            "for p in $(pgrep -x emu_agent_gnb); do kill -9 $p 2>/dev/null; done; "
            "sleep 1; echo cleanup_done"
        )
        try:
            _wsl_run(cleanup_script, timeout=10)
        except Exception:
            pass

        agent_flag = "1" if need_agent else "0"
        cmd = (
            f"bash {RUNNER_SCRIPT} {poc_binary} {agent_flag} "
            f"{self.poc_timeout} > /tmp/testbed_run.log 2>&1; "
            f"cat /tmp/testbed_run.log"
        )

        try:
            proc = _wsl_run(cmd, timeout=90)
            raw = proc.stdout
        except subprocess.TimeoutExpired:
            result.error = "Testbed run timed out"
            return result

        parsed = _parse_runner_output(raw)

        if not parsed.get("ric_started", False):
            result.error = "RIC failed to start"
            result.ric_stdout = parsed.get("ric_log", "")
            return result

        result.executed = True
        result.poc_ran = True
        result.poc_exit_code = parsed.get("poc_exit_code")
        result.poc_stdout = parsed.get("poc_output", "")
        result.ric_exit_code = parsed.get("ric_exit_code")
        result.ric_teardown_exit_code = parsed.get("ric_teardown_exit_code")
        result.ric_stdout = parsed.get("ric_log", "")
        result.agent_exit_code = parsed.get("agent_exit_code")
        result.agent_stdout = parsed.get("agent_log", "")

        return result

    def execute_poc_full(
        self,
        c_source: str,
        poc_name: str = "poc",
        need_agent: bool = False,
        needs_asn: bool = False,
    ) -> TestbedResult:
        """Compile and run a PoC in one step."""
        result = TestbedResult()

        ok, bin_path, err = self.compile_poc(c_source, poc_name, needs_asn=needs_asn)
        result.poc_compiled = ok
        if not ok:
            result.poc_compile_error = err
            result.error = f"Compilation failed: {err}"
            return result

        run_result = self.run_poc(bin_path, need_agent=need_agent)

        # Merge
        run_result.poc_compiled = True
        run_result.poc_compile_error = ""
        return run_result
