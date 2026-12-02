"""Baseline capture helper (pure monitoring).

Capture the E2 SCTP flow between the RIC and an xApp/E2-node during a NORMAL (benign)
session, then extract each E2AP message as a raw PER `.per` file to seed the codec bridge
(`codec.transform` / `generate_variant`). This only observes traffic and parses a pcap; it
sends nothing and crafts nothing.

Split so the privileged half is yours:
  * `capture_command(...)` -> the tcpdump line to run (capturing on `lo` needs root, so run
    it with sudo yourself). Or `run_capture(...)` executes it and surfaces the privilege
    error clearly.
  * `extract_baselines(pcap, out_dir)` -> pure-Python: parse the pcap, pull every SCTP DATA
    chunk payload, keep the ones that decode as E2AP (via the codec tool), and save each as
    `baseline_pc<procedureCode>_<i>.per`. No privilege needed to read a pcap.
"""
from __future__ import annotations

import os
import struct
import subprocess

from ..runner import (
    POC_BUILD_DIR, _wsl_run, _wsl_write_file, FLEXRIC_BUILD, RIC_BIN, AGENT_BIN)
from . import codec

XAPP_KPM = f"{FLEXRIC_BUILD}/examples/xApp/c/monitor/xapp_kpm_moni"

# ---- autonomous baseline acquisition by OBSERVATION (MiTM paradigm) --------------------
# Orchestrate a benign xApp<->RIC<->E2-node session and capture it, so a valid baseline for
# EVERY message type that normal operation carries (E2 Setup, Subscription req/resp,
# Indication, Subscription-Delete req/resp) is learned from real traffic — no hand-written
# constructors, no synthesis (asn_random_fill crashes on E2AP's information-object open types).
# tcpdump on loopback needs cap_net_raw; grant it ONCE with
#   sudo setcap cap_net_raw,cap_net_admin+ep /usr/bin/tcpdump
# after which this runs fully automatically with no sudo.
_BENIGN_CAPTURE = r"""#!/bin/bash
PCAP="$1"; DUR="${2:-15}"
RIC="__RIC__"; AG="__AG__"; XAPP="__XAPP__"
for p in nearRT-RIC emu_agent_gnb xapp_kpm_moni tcpdump; do pkill -9 -x $p 2>/dev/null; done
sleep 1
$RIC > /tmp/cap_ric.log 2>&1 & RP=$!
sleep 3
# Start the capture BEFORE the E2 node connects, so the E2 Setup handshake is recorded too.
tcpdump -i lo -s 0 -w "$PCAP" 'sctp and (port 36421 or port 36422)' > /tmp/cap_td.log 2>&1 & TD=$!
sleep 1
if ! kill -0 $TD 2>/dev/null; then echo "@@TCPDUMP_FAILED@@"; cat /tmp/cap_td.log; fi
$AG > /tmp/cap_ag.log 2>&1 & AP=$!
sleep 4
# benign xApp: subscribe -> receive indications -> on exit rm_report_sm (delete) = full cycle
XAPP_DUR=$DUR timeout $((DUR+15)) $XAPP > /tmp/cap_xapp.log 2>&1 & XP=$!
wait $XP 2>/dev/null
sleep 2
kill $TD 2>/dev/null; wait $TD 2>/dev/null
kill -9 $AP $RP 2>/dev/null
echo "@@PCAP_SIZE=$(stat -c%s "$PCAP" 2>/dev/null || echo 0)@@"
echo "@@XAPP_IND=$(grep -cE 'RRU.Prb|UE ID' /tmp/cap_xapp.log 2>/dev/null)@@"
""".replace("__RIC__", RIC_BIN).replace("__AG__", AGENT_BIN).replace("__XAPP__", XAPP_KPM)

_WSL_CAPTURE_SH = f"{POC_BUILD_DIR}/benign_capture.sh"


def capture_benign_session(pcap_path: str = "/tmp/benign.pcap", duration: int = 15) -> dict:
    """Run a benign RIC + E2-node + KPM-xApp session and capture the E2 SCTP flow to
    ``pcap_path``. Returns ``{ok, pcap_size, tcpdump_ok, stdout}``. Needs tcpdump's
    cap_net_raw (granted once, see module docstring); no per-run sudo."""
    _wsl_write_file(_WSL_CAPTURE_SH, _BENIGN_CAPTURE)
    _wsl_run(f"chmod +x {_WSL_CAPTURE_SH}", timeout=5)
    r = _wsl_run(f"{_WSL_CAPTURE_SH} {pcap_path} {int(duration)}", timeout=duration + 60)
    out = (r.stdout or "") + (r.stderr or "")
    import re as _re
    m = _re.search(r"@@PCAP_SIZE=(\d+)@@", out)
    size = int(m.group(1)) if m else 0
    return {"ok": size > 0, "pcap_size": size,
            "tcpdump_ok": "@@TCPDUMP_FAILED@@" not in out, "stdout": out[-1200:]}


# (procedureCode, present) -> canonical message-type name the XER bridge resolves by.
_MSG_BY_PC_PRESENT = {
    (1, "init"): "E2_SETUP_REQUEST",
    (1, "succ"): "E2_SETUP_RESPONSE",
    (5, "init"): "RIC_INDICATION",
    (8, "init"): "RIC_SUBSCRIPTION_REQUEST",
    (8, "succ"): "RIC_SUBSCRIPTION_RESPONSE",
    (9, "init"): "RIC_SUBSCRIPTION_DELETE_REQUEST",
    (9, "succ"): "RIC_SUBSCRIPTION_DELETE_RESPONSE",
}


def _classify_baselines(carved: list[str], out_dir: str) -> dict:
    """Decode each carved .per with the XER tool, classify by (procedureCode, present), and
    copy it to a canonical ``<out_dir>/obs_<MSG_TYPE>.per``. Returns {msg_type: wsl_path}."""
    codec.build_xer()
    import re as _re
    named: dict[str, str] = {}
    for p in carved:
        codec.to_xer(p, "/tmp/_classify.xml")
        cat = _wsl_run("cat /tmp/_classify.xml", timeout=10)
        xml = cat.stdout or ""
        m = _re.search(r"<procedureCode>(\d+)", xml)
        if not m:
            continue
        pc = int(m.group(1))
        present = ("init" if "<initiatingMessage>" in xml else
                   "succ" if "<successfulOutcome>" in xml else
                   "unsucc" if "<unsuccessfulOutcome>" in xml else "")
        msg = _MSG_BY_PC_PRESENT.get((pc, present))
        if msg and msg not in named:  # first valid instance per type
            dst = f"{out_dir}/obs_{msg}.per"
            _wsl_run(f"cp {p} {dst}", timeout=5)
            named[msg] = dst
    return named


def refresh_baselines(out_dir: str = "/tmp/baselines", duration: int = 15) -> dict:
    """Autonomous baseline acquisition by OBSERVATION: capture a benign session, carve every
    message it carried, and name one canonical baseline per message type (obs_<TYPE>.per). The
    system learns valid message templates by watching normal operation — no hand-crafting, no
    synthesis (asn_random_fill crashes on E2AP's open types). Returns {ok, by_type, capture}."""
    cap = capture_benign_session("/tmp/benign.pcap", duration)
    if not cap.get("ok"):
        hint = ("" if cap.get("tcpdump_ok") else
                " — tcpdump lacks cap_net_raw; run once: "
                "sudo setcap cap_net_raw,cap_net_admin+ep /usr/bin/tcpdump")
        return {"ok": False, "capture": cap, "error": f"no packets captured{hint}"}
    _wsl_run(f"mkdir -p {out_dir}", timeout=5)
    ext = extract_baselines("/tmp/benign.pcap", out_dir)
    by_type = _classify_baselines(ext.get("saved", []), out_dir)
    return {"ok": bool(by_type), "by_type": by_type,
            "n_messages": len(ext.get("saved", [])), "capture": cap}


# ---- capture (privileged; you run it) -------------------------------------------------
def capture_command(out_pcap: str, iface: str = "lo", seconds: int = 20,
                    ports=(36421, 36422)) -> str:
    """The tcpdump command to capture the E2 SCTP flow (run it with sudo)."""
    pf = " or ".join(f"port {int(p)}" for p in ports)
    return f"sudo timeout {int(seconds)} tcpdump -i {iface} -s 0 -w {out_pcap} 'sctp and ({pf})'"


def run_capture(out_pcap: str, iface: str = "lo", seconds: int = 20, ports=(36421, 36422)) -> dict:
    """Run the capture (needs root — tcpdump on lo). Returns {ok, cmd, stderr}. If it fails on
    privileges, run `capture_command(...)` yourself with sudo."""
    cmd = capture_command(out_pcap, iface, seconds, ports)
    r = _wsl_run(cmd, timeout=seconds + 15)
    err = (r.stderr or r.stdout or "")
    return {"ok": os.path.exists(out_pcap) or "packets captured" in err, "cmd": cmd,
            "stderr": err[-500:]}


# ---- pcap / SCTP parsing (no privilege) -----------------------------------------------
# Minimal pcap reader + link/IPv4/SCTP DATA-chunk carver. Handles the common link-layer
# types tcpdump uses on loopback; for anything exotic, capture with tshark instead.
_DLT_NULL, _DLT_EN10MB, _DLT_RAW, _DLT_LINUX_SLL, _DLT_LINUX_SLL2 = 0, 1, 101, 113, 276


def _l2_payload(dlt: int, pkt: bytes):
    """Strip the link layer, return (ethertype_is_ipv4, ip_bytes) or (False, b'')."""
    if dlt == _DLT_EN10MB:
        if len(pkt) < 14:
            return False, b""
        return struct.unpack(">H", pkt[12:14])[0] == 0x0800, pkt[14:]
    if dlt == _DLT_NULL:
        if len(pkt) < 4:
            return False, b""
        fam = struct.unpack("<I", pkt[:4])[0]
        return fam == 2, pkt[4:]
    if dlt == _DLT_RAW:
        return (len(pkt) > 0 and (pkt[0] >> 4) == 4), pkt
    if dlt == _DLT_LINUX_SLL:
        if len(pkt) < 16:
            return False, b""
        return struct.unpack(">H", pkt[14:16])[0] == 0x0800, pkt[16:]
    if dlt == _DLT_LINUX_SLL2:
        if len(pkt) < 20:
            return False, b""
        return struct.unpack(">H", pkt[0:2])[0] == 0x0800, pkt[20:]
    return False, b""


def _sctp_data_payloads(ip: bytes):
    """From an IPv4 packet carrying SCTP, yield each DATA chunk's user payload bytes."""
    if len(ip) < 20 or (ip[0] >> 4) != 4:
        return
    ihl = (ip[0] & 0x0F) * 4
    if ip[9] != 132:  # protocol != SCTP
        return
    sctp = ip[ihl:]
    off = 12  # skip SCTP common header
    while off + 4 <= len(sctp):
        ctype = sctp[off]
        clen = struct.unpack(">H", sctp[off + 2:off + 4])[0]
        if clen < 4 or off + clen > len(sctp):
            break
        if ctype == 0 and clen > 16:  # DATA chunk: 16-byte chunk header, then user data
            yield sctp[off + 16: off + clen]
        off += (clen + 3) & ~3  # chunks are 4-byte aligned


def iter_pcap_e2ap(pcap_path: str):
    """Yield each SCTP DATA chunk payload from a pcap (candidate E2AP messages)."""
    with open(pcap_path, "rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24:
            return
        magic = hdr[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            en = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            en = ">"
        else:
            return
        dlt = struct.unpack(en + "I", hdr[20:24])[0]
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            incl = struct.unpack(en + "IIII", rh)[2]
            pkt = f.read(incl)
            if len(pkt) < incl:
                break
            is_ip, ipb = _l2_payload(dlt, pkt)
            if not is_ip:
                continue
            for payload in _sctp_data_payloads(ipb):
                yield payload


def extract_baselines(pcap_path: str, out_dir: str) -> dict:
    """Carve E2AP messages from a pcap and save each that decodes as a baseline `.per`.

    Runs in WSL (writes the candidate bytes to a WSL temp path and asks the codec tool to
    decode). Returns {saved: [wsl_paths], skipped: n}. `out_dir` is a WSL directory.
    """
    codec.build()
    _wsl_run(f"mkdir -p {out_dir}", timeout=5)
    saved, skipped, seen = [], 0, set()
    for i, payload in enumerate(iter_pcap_e2ap(pcap_path)):
        if not payload or payload in seen:
            continue
        seen.add(payload)
        tmp = f"{POC_BUILD_DIR}/cand_{i}.per"
        # write raw bytes to WSL via a hex round-trip (no shell quoting of binary)
        _wsl_write_file(tmp + ".hex", payload.hex())
        _wsl_run(f"xxd -r -p {tmp}.hex > {tmp}", timeout=10)
        r = _wsl_run(f"{codec._WSL_BIN} {tmp} {tmp}.out 2>&1", timeout=15)
        out = r.stdout or ""
        if "RESULT OK" in out:
            pc = "x"
            for tok in out.split():
                if tok.startswith("procedureCode="):
                    pc = tok.split("=", 1)[1]
            dst = f"{out_dir}/baseline_pc{pc}_{i}.per"
            _wsl_run(f"cp {tmp} {dst}", timeout=5)
            saved.append(dst)
        else:
            skipped += 1
    return {"saved": saved, "skipped": skipped}
