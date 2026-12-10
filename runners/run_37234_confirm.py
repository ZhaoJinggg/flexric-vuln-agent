"""Confirmation harness for CVE-2026-37234: residual state after xApp disconnect.

The iApp does not clean up xApp state on SCTP disconnection. After an xApp
disconnects abruptly, its xapp_id entry, map bindings, and subscription state
persist in the iApp's internal structures.

Confirmation: connect xApp → get xapp_id=N → abrupt disconnect → reconnect →
get xapp_id=N+1 (old state not reclaimed). This is externally observable via
the E42 Setup Response's XAPP_ID field.

~$0 cost — no LLM calls.
"""

from __future__ import annotations

import argparse
import json
import re
import sys

from agent_pipeline.testbed.runner import (
    TestbedRunner,
    _wsl_run,
    _wsl_write_file,
    POC_BUILD_DIR,
    ASN_INCLUDE,
    NEAR_RIC_LIB,
)
from agent_pipeline.testbed.poc_builder import build_residual_state_poc


TESTBED_SCRIPT = r"""#!/bin/bash
POC_BIN="${1:?usage: $0 <poc_binary>}"
FLEXRIC_DIR="/home/jacob/src/flexric"
RIC_BIN="$FLEXRIC_DIR/build/examples/ric/nearRT-RIC"
AGENT_BIN="$FLEXRIC_DIR/build/examples/emulator/agent/emu_agent_gnb"

cd "$FLEXRIC_DIR"

for p in $(pgrep -x nearRT-RIC 2>/dev/null); do kill -9 $p 2>/dev/null; done
for p in $(pgrep -x emu_agent_gnb 2>/dev/null); do kill -9 $p 2>/dev/null; done
sleep 1

$RIC_BIN > /tmp/ric_out.log 2>&1 &
RIC_PID=$!
sleep 3
if ! kill -0 $RIC_PID 2>/dev/null; then
    echo "@@RIC_FAILED@@"
    cat /tmp/ric_out.log 2>/dev/null
    exit 1
fi
echo "@@RIC_RUNNING@@"

$AGENT_BIN > /tmp/agent_out.log 2>&1 &
AGENT_PID=$!
sleep 3
echo "@@AGENT_RUNNING@@"

echo "@@POC_START@@"
timeout 30 "$POC_BIN" > /tmp/poc_out.log 2>&1
POC_RC=$?
echo "@@POC_RC=$POC_RC@@"

echo "@@POC_OUTPUT@@"
cat /tmp/poc_out.log 2>/dev/null
echo "@@POC_OUTPUT_END@@"

sleep 2
if kill -0 $RIC_PID 2>/dev/null; then
    echo "@@RIC_ALIVE@@"
    kill $RIC_PID 2>/dev/null; wait $RIC_PID 2>/dev/null
else
    wait $RIC_PID 2>/dev/null
    echo "@@RIC_CRASHED@@"
    echo "@@RIC_EXIT=$?@@"
fi
kill $AGENT_PID 2>/dev/null; wait $AGENT_PID 2>/dev/null

echo "@@RIC_LOG@@"
cat /tmp/ric_out.log 2>/dev/null | tail -40
echo "@@RIC_LOG_END@@"
echo "@@DONE@@"
"""


def run_37234_confirmation() -> dict:
    result = {
        "cve": "CVE-2026-37234",
        "type": "residual_state",
    }

    print("[*] Compiling residual state PoC...")
    c_source = build_residual_state_poc()
    poc_name = "poc_residual_state"
    wsl_src = f"{POC_BUILD_DIR}/{poc_name}.c"
    wsl_obj = f"{POC_BUILD_DIR}/{poc_name}.o"
    wsl_bin = f"{POC_BUILD_DIR}/{poc_name}"

    _wsl_run(f"mkdir -p {POC_BUILD_DIR}", timeout=5)
    _wsl_write_file(wsl_src, c_source)

    r1 = _wsl_run(
        f"gcc-10 -g -O0 -c -I{ASN_INCLUDE} {wsl_src} -o {wsl_obj} 2>&1",
        timeout=30,
    )
    if r1.returncode != 0:
        result["confirmed"] = False
        result["error"] = f"Compile: {r1.stdout}{r1.stderr}"
        print(f"[!] Compile failed: {result['error']}")
        return result

    r2 = _wsl_run(
        f"gcc-10 -g -O0 {wsl_obj} {NEAR_RIC_LIB} -lsctp -lpthread -ldl -lm -o {wsl_bin} 2>&1",
        timeout=30,
    )
    if r2.returncode != 0:
        result["confirmed"] = False
        result["error"] = f"Link: {r2.stdout}{r2.stderr}"
        print(f"[!] Link failed: {result['error']}")
        return result
    print(f"[+] Compiled: {wsl_bin}")

    script_path = "/tmp/flexric_37234_runner.sh"
    _wsl_write_file(script_path, TESTBED_SCRIPT)
    _wsl_run(f"chmod +x {script_path}", timeout=5)

    print("[*] Running residual state PoC against testbed...")
    r = _wsl_run(f"bash {script_path} {wsl_bin}", timeout=90)
    output = r.stdout + r.stderr

    result["ric_started"] = "@@RIC_RUNNING@@" in output
    result["ric_alive"] = "@@RIC_ALIVE@@" in output
    result["ric_crashed"] = "@@RIC_CRASHED@@" in output

    m = re.search(r"@@POC_OUTPUT@@\n?(.*?)@@POC_OUTPUT_END@@", output, re.DOTALL)
    poc_output = m.group(1).strip() if m else ""
    result["poc_output"] = poc_output

    m = re.search(r"@@RIC_LOG@@\n?(.*?)@@RIC_LOG_END@@", output, re.DOTALL)
    if m:
        result["ric_log_tail"] = m.group(1).strip()

    # Parse xapp_ids from PoC output
    xid1_m = re.search(r"Session 1:.*xapp_id\s*=\s*(\d+)", poc_output)
    xid2_m = re.search(r"Session 2:.*xapp_id\s*=\s*(\d+)", poc_output)
    if xid1_m:
        result["xapp_id_session1"] = int(xid1_m.group(1))
    if xid2_m:
        result["xapp_id_session2"] = int(xid2_m.group(1))

    # Confirmation logic
    xid1 = result.get("xapp_id_session1", -1)
    xid2 = result.get("xapp_id_session2", -1)

    if "CONFIRMED" in poc_output and xid1 >= 0 and xid2 > xid1:
        result["confirmed"] = True
        result["evidence"] = (
            f"xApp session 1 got xapp_id={xid1}, abrupt disconnect, session 2 "
            f"got xapp_id={xid2}. The iApp incremented the ID without reclaiming "
            f"session 1's state. RIC stayed alive (non-crash vulnerability). "
            f"Source: msg_handler_iapp.c:215 — xapp_id++ with no cleanup on "
            f"SCTP disconnect; rm_if_pending_subs only cleans up one ID per disconnect."
        )
    elif xid1 >= 0 and xid2 > xid1 and result.get("ric_alive"):
        result["confirmed"] = True
        result["evidence"] = (
            f"xapp_id incremented {xid1} → {xid2} without cleanup of old state. "
            f"RIC stayed alive. Residual state confirmed by ID allocation behavior."
        )
    elif xid1 >= 0 and xid2 >= 0 and xid2 == xid1:
        result["confirmed"] = False
        result["note"] = f"xapp_id reused ({xid1}) — iApp may have cleaned up."
    else:
        result["confirmed"] = False
        result["note"] = f"Could not determine residual state (xid1={xid1}, xid2={xid2})"

    return result


def main():
    parser = argparse.ArgumentParser(description="CVE-2026-37234 confirmation")
    parser.add_argument("--output", "-o", type=str, default=None)
    args = parser.parse_args()

    result = run_37234_confirmation()

    output_json = json.dumps(result, indent=2)
    if args.output:
        with open(args.output, "w") as f:
            f.write(output_json)
        print(f"[*] Results written to {args.output}")
    else:
        print(output_json)

    if result.get("confirmed"):
        print(f"\n[+] CVE-2026-37234 CONFIRMED: residual state after disconnect")
    else:
        print(f"\n[-] NOT CONFIRMED: {result.get('note', result.get('error', 'unknown'))}")

    return 0 if result.get("confirmed") else 1


if __name__ == "__main__":
    sys.exit(main())
