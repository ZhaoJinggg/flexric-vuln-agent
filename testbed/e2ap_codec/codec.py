"""E2AP codec bridge (option B).

Decode an E2AP PER message -> (optionally) set one ProtocolIE field -> re-encode, using
FlexRIC's OWN v2_03 asn1c codec (via the `e2ap_codec_tool.c` built here). This is the
message-variant *generator* half: it produces a valid, constraint-checked E2AP message from
a captured baseline by editing a field. It does NO networking and sends nothing — transport
(SCTP) and confirmation (CrashDetector / MINO) are handled by the existing testbed.

asn1tools (pure Python) covers only the inner E2SM payloads; the outer E2AP PDU needs an
asn1c codec, so we reuse FlexRIC's (open, already built), not any third-party binary.
"""
from __future__ import annotations

import os

from ..runner import (  # reuse the exact include/lib paths and WSL bridge
    ASN_INCLUDE, NEAR_RIC_LIB, POC_BUILD_DIR, _wsl_run, _wsl_write_file,
)

_SRC = os.path.join(os.path.dirname(__file__), "e2ap_codec_tool.c")
_WSL_SRC = f"{POC_BUILD_DIR}/e2ap_codec_tool.c"
_WSL_OBJ = f"{POC_BUILD_DIR}/e2ap_codec_tool.o"
_WSL_BIN = f"{POC_BUILD_DIR}/e2ap_codec_tool"


def build() -> tuple[bool, str]:
    """Compile the codec tool in WSL against FlexRIC's v2_03 codec. Returns (ok, error)."""
    with open(_SRC, "r", encoding="utf-8") as f:
        src = f.read()
    _wsl_write_file(_WSL_SRC, src)
    r1 = _wsl_run(f"gcc-10 -g -O0 -c -I{ASN_INCLUDE} {_WSL_SRC} -o {_WSL_OBJ} 2>&1", timeout=60)
    if r1.returncode != 0:
        return False, f"compile: {r1.stdout}{r1.stderr}"
    r2 = _wsl_run(
        f"gcc-10 -g -O0 {_WSL_OBJ} {NEAR_RIC_LIB} -lsctp -lpthread -ldl -lm -o {_WSL_BIN} 2>&1",
        timeout=60)
    if r2.returncode != 0:
        return False, f"link: {r2.stdout}{r2.stderr}"
    return True, ""


def transform(in_per: str, out_per: str, set_ranfunc: int | None = None) -> dict:
    """Decode the E2AP message at WSL path ``in_per``, optionally set RANfunctionID, and
    re-encode to WSL path ``out_per``.

    Returns ``{ok, rejected, stdout}``. The asn1c codec enforces ASN.1 constraints, so an
    out-of-range value comes back ``rejected`` (ENCODE_REJECTED) instead of producing an
    invalid message — i.e. structure/constraint-awareness is free from the codec.
    """
    args = f"{in_per} {out_per}"
    if set_ranfunc is not None:
        args += f" --set-ranfunc {int(set_ranfunc)}"
    r = _wsl_run(f"{_WSL_BIN} {args} 2>&1", timeout=20)
    out = (r.stdout or "").strip()
    return {"ok": "RESULT OK" in out, "rejected": "ENCODE_REJECTED" in out, "stdout": out}


# Which logical field a candidate names -> how this codec edits it. Extend as more
# per-message field edits are added to e2ap_codec_tool.c.
_SUPPORTED_FIELDS = {"RANfunctionID"}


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
    return {"ok": False, "rejected": False,
            "stdout": f"unsupported field edit: {field!r} (supported: {sorted(_SUPPORTED_FIELDS)})"}
