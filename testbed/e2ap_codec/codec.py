"""E2AP codec bridge (option B).

Decode an E2AP PER message -> (optionally) set one ProtocolIE field -> re-encode, using
FlexRIC's OWN v2_03 asn1c codec (via the `e2ap_codec_tool.c` built here), then optionally
inject the result over SCTP to a running RIC (via `e2ap_inject.c`).

The full pipeline: generate_variant() -> inject() -> check RIC log.
Or end-to-end: run_variant() starts RIC + agent, injects, returns crash status.

asn1tools (pure Python) covers only the inner E2SM payloads; the outer E2AP PDU needs an
asn1c codec, so we reuse FlexRIC's (open, already built), not any third-party binary.
"""
from __future__ import annotations

import os
import re
import time

from ..runner import (
    ASN_INCLUDE, NEAR_RIC_LIB, POC_BUILD_DIR, _wsl_run, _wsl_write_file,
    FLEXRIC_SRC, RIC_BIN, AGENT_BIN,
)

_SRC = os.path.join(os.path.dirname(__file__), "e2ap_codec_tool.c")
_WSL_SRC = f"{POC_BUILD_DIR}/e2ap_codec_tool.c"
_WSL_OBJ = f"{POC_BUILD_DIR}/e2ap_codec_tool.o"
_WSL_BIN = f"{POC_BUILD_DIR}/e2ap_codec_tool"

_INJ_SRC = os.path.join(os.path.dirname(__file__), "e2ap_inject.c")
_WSL_INJ_SRC = f"{POC_BUILD_DIR}/e2ap_inject.c"
_WSL_INJ_BIN = f"{POC_BUILD_DIR}/e2ap_inject"


def build() -> tuple[bool, str]:
    """Compile the codec tool AND the injector in WSL. Returns (ok, error)."""
    # Codec tool (needs asn1c headers + libnear_ric)
    with open(_SRC, "r", encoding="utf-8") as f:
        _wsl_write_file(_WSL_SRC, f.read())
    r1 = _wsl_run(f"gcc-10 -g -O0 -c -I{ASN_INCLUDE} {_WSL_SRC} -o {_WSL_OBJ} 2>&1", timeout=60)
    if r1.returncode != 0:
        return False, f"codec compile: {r1.stdout}{r1.stderr}"
    r2 = _wsl_run(
        f"gcc-10 -g -O0 {_WSL_OBJ} {NEAR_RIC_LIB} -lsctp -lpthread -ldl -lm -o {_WSL_BIN} 2>&1",
        timeout=60)
    if r2.returncode != 0:
        return False, f"codec link: {r2.stdout}{r2.stderr}"

    # Injector (only needs libsctp, no asn1c)
    with open(_INJ_SRC, "r", encoding="utf-8") as f:
        _wsl_write_file(_WSL_INJ_SRC, f.read())
    r3 = _wsl_run(
        f"gcc-10 -g -O0 {_WSL_INJ_SRC} -o {_WSL_INJ_BIN} -lsctp 2>&1", timeout=60)
    if r3.returncode != 0:
        return False, f"inject compile: {r3.stdout}{r3.stderr}"
    return True, ""


def transform(in_per: str, out_per: str, set_ranfunc: int | None = None,
              set_ricreq: int | None = None) -> dict:
    """Decode the E2AP message at WSL path ``in_per``, optionally set RANfunctionID, and
    re-encode to WSL path ``out_per``.

    Returns ``{ok, rejected, stdout}``. The asn1c codec enforces ASN.1 constraints, so an
    out-of-range value comes back ``rejected`` (ENCODE_REJECTED) instead of producing an
    invalid message — i.e. structure/constraint-awareness is free from the codec.
    """
    args = f"{in_per} {out_per}"
    if set_ranfunc is not None:
        args += f" --set-ranfunc {int(set_ranfunc)}"
    if set_ricreq is not None:
        args += f" --set-ricreq {int(set_ricreq)}"
    r = _wsl_run(f"{_WSL_BIN} {args} 2>&1", timeout=20)
    out = (r.stdout or "").strip()
    return {"ok": "RESULT OK" in out, "rejected": "ENCODE_REJECTED" in out, "stdout": out}


# Which logical field a candidate names -> how this codec edits it. Extend as more
# per-message field edits are added to e2ap_codec_tool.c.
_SUPPORTED_FIELDS = {"RANfunctionID", "RICrequestID"}


def generate_variant(baseline_per: str, out_per: str, edit: dict) -> dict:
    """Produce a variant E2AP message from a captured baseline by applying ONE directed field
    edit, e.g. the field a discovery candidate names.

    ``edit`` = ``{"field": <name>, "value": <v>}``. Currently supports ``"RANfunctionID"``
    (the unchecked-reference / ``sm_plugin_ric`` class). Returns ``transform()``'s result
    (``{ok, rejected, stdout}``); ``rejected`` means the value violates the field's ASN.1
    constraint and no message was written. Produces bytes only — SCTP transport and the
    orchestrator's confirmation (CrashDetector / MINO) are the existing testbed's job.
    """
    field = (edit or {}).get("field")
    if field == "RANfunctionID":
        return transform(baseline_per, out_per, set_ranfunc=int(edit["value"]))
    if field == "RICrequestID":
        return transform(baseline_per, out_per, set_ricreq=int(edit["value"]))
    return {"ok": False, "rejected": False,
            "stdout": f"unsupported field edit: {field!r} (supported: {sorted(_SUPPORTED_FIELDS)})"}


def variant_c_array(baseline_per: str, out_per: str, edit: dict,
                    var_name: str = "E2AP_VARIANT") -> dict:
    """Produce a variant (``generate_variant``) and return its PER bytes as a C byte-array
    snippet, so a self-contained PoC can EMBED the valid message instead of ASN.1-encoding
    it from scratch. Returns ``{ok, rejected, c_array, n_bytes, stdout}``.

    ``c_array`` defines ``static const unsigned char <var_name>[]`` and ``<var_name>_LEN``.
    ``rejected`` means the edit violated the field's ASN.1 constraint (no bytes produced).
    """
    gen = generate_variant(baseline_per, out_per, edit)
    if not gen.get("ok"):
        return {"ok": False, "rejected": bool(gen.get("rejected")),
                "c_array": "", "n_bytes": 0, "stdout": gen.get("stdout", "")}
    # Read the produced bytes back binary-safe (hex round-trip, no shell quoting of binary).
    r = _wsl_run(f"xxd -p {out_per} | tr -d '\\n'", timeout=10)
    hexs = (r.stdout or "").strip()
    data = bytes.fromhex(hexs) if hexs else b""
    if not data:
        return {"ok": False, "rejected": False, "c_array": "", "n_bytes": 0,
                "stdout": f"could not read variant bytes: {hexs[:80]!r}"}
    body = ",".join(f"0x{b:02x}" for b in data)
    c = (f"static const unsigned char {var_name}[] = {{{body}}};\n"
         f"static const int {var_name}_LEN = {len(data)};")
    return {"ok": True, "rejected": False, "c_array": c, "n_bytes": len(data),
            "stdout": gen.get("stdout", "")}


def inject(per_path: str, host: str = "127.0.0.1", port: int = 36421) -> dict:
    """Send a PER-encoded E2AP message to a running RIC over SCTP.

    ``per_path`` is a WSL path to the message file. Returns
    ``{ok, sent, response, stdout}``.
    """
    r = _wsl_run(f"{_WSL_INJ_BIN} {per_path} {host} {port} 2>&1", timeout=15)
    out = (r.stdout or "").strip()
    return {
        "ok": "INJECT SENT" in out,
        "sent": "INJECT SENT" in out,
        "response": "GOT_RESPONSE" in out,
        "connect_failed": "CONNECT_FAILED" in out,
        "stdout": out,
    }


_CRASH_SITE_RE = re.compile(r"([A-Za-z0-9_./\-]+\.c):(\d+)")


_RUN_SCRIPT = r"""#!/bin/bash
# Codec injection test: start RIC + agent -> inject variant -> check crash.
# All in one script so backgrounding works within a single WSL session.
VARIANT_PER="$1"
NEED_AGENT="${2:-1}"
FLEXRIC_DIR="__FLEXRIC_SRC__"
RIC_BIN="__RIC_BIN__"
AGENT_BIN="__AGENT_BIN__"
INJECT_BIN="__INJECT_BIN__"

cd "$FLEXRIC_DIR"

# Clean stale
killall -9 nearRT-RIC emu_agent_gnb 2>/dev/null
sleep 1

# Start RIC
$RIC_BIN > /tmp/ric_codec_test.log 2>&1 &
RIC_PID=$!
sleep 4
if ! kill -0 $RIC_PID 2>/dev/null; then
    echo "@@RIC_FAILED@@"
    cat /tmp/ric_codec_test.log 2>/dev/null | tail -20
    echo "@@DONE@@"
    exit 1
fi
echo "@@RIC_RUNNING@@"

# Start agent
if [ "$NEED_AGENT" = "1" ]; then
    $AGENT_BIN > /tmp/agent_codec_test.log 2>&1 &
    AGENT_PID=$!
    sleep 4
    if kill -0 $AGENT_PID 2>/dev/null; then
        echo "@@AGENT_RUNNING@@"
    else
        echo "@@AGENT_FAILED@@"
    fi
fi

# Inject
echo "@@INJECT_START@@"
$INJECT_BIN "$VARIANT_PER" 127.0.0.1 36421
echo "@@INJECT_RC=$?@@"

sleep 3

# Check RIC
if kill -0 $RIC_PID 2>/dev/null; then
    echo "@@RIC_ALIVE@@"
    echo "@@RIC_EXIT=0@@"
    kill $RIC_PID 2>/dev/null
    wait $RIC_PID 2>/dev/null
else
    wait $RIC_PID 2>/dev/null
    RIC_RC=$?
    echo "@@RIC_CRASHED@@"
    echo "@@RIC_EXIT=$RIC_RC@@"
fi

# Agent cleanup
if [ -n "$AGENT_PID" ]; then
    kill $AGENT_PID 2>/dev/null
    wait $AGENT_PID 2>/dev/null || true
fi

echo "@@RIC_LOG@@"
cat /tmp/ric_codec_test.log 2>/dev/null | tail -60
echo "@@RIC_LOG_END@@"
echo "@@DONE@@"
""".replace("__FLEXRIC_SRC__", FLEXRIC_SRC).replace(
    "__RIC_BIN__", RIC_BIN).replace(
    "__AGENT_BIN__", AGENT_BIN).replace(
    "__INJECT_BIN__", _WSL_INJ_BIN)

_WSL_RUN_SCRIPT = f"{POC_BUILD_DIR}/codec_inject_test.sh"


def run_variant(
    baseline_per: str,
    edit: dict,
    need_agent: bool = True,
) -> dict:
    """End-to-end: start RIC (+ agent) -> generate variant -> inject -> check crash.

    Returns ``{generated, injected, ric_crashed, ric_exit_code, crash_site, ric_log}``.
    """
    variant_per = "/tmp/codec_variant.per"
    result: dict = {
        "generated": False, "injected": False,
        "ric_crashed": False, "ric_exit_code": None,
        "crash_site": "", "ric_log": "", "detail": "",
    }

    # 1. Generate variant
    gen = generate_variant(baseline_per, variant_per, edit)
    result["gen_stdout"] = gen.get("stdout", "")
    if not gen.get("ok"):
        result["detail"] = f"generate failed: {gen}"
        return result
    result["generated"] = True

    # 2. Install and run the test script (single WSL session)
    _wsl_write_file(_WSL_RUN_SCRIPT, _RUN_SCRIPT)
    _wsl_run(f"chmod +x {_WSL_RUN_SCRIPT}", timeout=5)

    agent_flag = "1" if need_agent else "0"
    r = _wsl_run(f"{_WSL_RUN_SCRIPT} {variant_per} {agent_flag}", timeout=60)
    out = (r.stdout or "") + (r.stderr or "")
    result["script_stdout"] = out

    # 3. Parse output
    result["injected"] = "@@INJECT_START@@" in out
    result["ric_crashed"] = "@@RIC_CRASHED@@" in out

    m = re.search(r"@@RIC_EXIT=(\d+)@@", out)
    if m:
        result["ric_exit_code"] = int(m.group(1))

    # Extract RIC log
    log_match = re.search(r"@@RIC_LOG@@\n?(.*?)@@RIC_LOG_END@@", out, re.DOTALL)
    ric_log = log_match.group(1).strip() if log_match else ""
    result["ric_log"] = ric_log

    # Extract crash site from log
    if result["ric_crashed"]:
        for line in ric_log.splitlines():
            low = line.lower()
            if any(k in low for k in ("assert", "failed", "sigabrt", "signal ", "segfault")):
                m2 = _CRASH_SITE_RE.search(line)
                if m2:
                    result["crash_site"] = f"{os.path.basename(m2.group(1))}:{m2.group(2)}"
                    break

    return result
