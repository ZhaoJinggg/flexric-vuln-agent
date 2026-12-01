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

from ..runner import POC_BUILD_DIR, _wsl_run, _wsl_write_file
from . import codec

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
