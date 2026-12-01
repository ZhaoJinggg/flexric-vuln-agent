# E2AP codec bridge (`e2ap_codec`)

Decode an E2AP PER message → optionally set one ProtocolIE field → re-encode, using
**FlexRIC's own v2_03 asn1c codec**. This is the *message-variant generator* that unblocks
the exploitation agent: instead of synthesising a valid APER-encoded E2AP message from
scratch (which an LLM cannot reliably do — APER is bit-level and context-dependent), we
start from a captured **baseline** message, edit one field, and let the codec re-encode it.

## Why this exists

The exploitation agent got stuck authoring valid outer-E2AP messages (e.g. a `RIC_INDICATION`
carrying an unregistered `RANfunctionID`): hand-rolling APER failed, and messages that did
not decode died at the RIC's ASN.1 decoder before reaching the target handler. The standard
answer in this domain is **decode → mutate → re-encode on a valid baseline** (cf. ORANClaw,
WiSec '26 — structure-aware MiTM E2 fuzzing; Zotero `7LIAIFNS`).

Finding (validated 2026-12-01): `asn1tools` (pure Python) round-trips **E2SM** payloads
byte-exact but **cannot compile the outer E2AP PDU** (its information-object-class
containers). So the outer message must go through an asn1c-generated codec — we reuse
**FlexRIC's** (open, already built in the testbed), not ORANClaw's commercial
Objective-Systems binaries (their repo also ships no LICENSE).

## What it does / does not do

- **Does:** decode a PER E2AP message, inspect it, set a field, re-encode to PER. The codec
  **enforces ASN.1 constraints** automatically — e.g. `RANfunctionID ::= INTEGER (0..4095)`,
  so `9999` is rejected (`ENCODE_REJECTED`) while `999` (in range, unregistered) encodes.
  Structure/constraint-awareness therefore comes for free.
- **Does NOT:** open any socket or send anything. Transport (SCTP + the E2 setup handshake)
  and confirmation (`CrashDetector` / `MINO`) are the existing testbed's job. The live
  injection step is run by the researcher on their own testbed; this module only produces
  the message bytes.

## Files

- `e2ap_codec_tool.c` — the codec tool (pure transformation, no networking). Built against
  `-I$ASN_INCLUDE` and linked with `libnear_ric.a` (same flags as the testbed's `needs_asn`
  path).
- `codec.py` — `build()` compiles it in WSL; `transform(in_per, out_per, set_ranfunc=...)`
  runs it and returns `{ok, rejected, stdout}`.

## Usage

```python
from agent_pipeline.testbed.e2ap_codec import build, transform, generate_variant
build()  # compile once

# low-level: baseline = a captured valid RIC_INDICATION (WSL path); set RANfunctionID
r = transform("/tmp/baseline_ind.per", "/tmp/variant.per", set_ranfunc=999)
# r["ok"] -> /tmp/variant.per now holds a valid E2AP message with the edited field

# candidate-facing: a discovery candidate names {field, value}; produce the variant bytes
r = generate_variant("/tmp/baseline_ind.per", "/tmp/variant.per",
                     edit={"field": "RANfunctionID", "value": 999})
# r["rejected"] is True if the value violated the field's ASN.1 constraint
```

## Baselines (`capture.py`)

A baseline is one *valid* E2AP message per type, used as the seed to edit. `capture.py`
gets them from a **normal (benign)** xApp↔RIC session — pure monitoring, nothing is sent:

```python
from agent_pipeline.testbed.e2ap_codec import capture_command, extract_baselines
print(capture_command("/tmp/e2.pcap", seconds=20))   # run THIS yourself with sudo
# ...while a benign xApp (e.g. the KPM monitor) talks to the RIC...
extract_baselines("/tmp/e2.pcap", "/tmp/baselines")   # no privilege: carve + decode + save
# -> saves baseline_pc<procedureCode>_<i>.per for every SCTP payload that decodes as E2AP
```

The capture step needs root (tcpdump on `lo`), so **you run it** (`capture_command(...)` /
`run_capture(...)`). Extraction is a pure-Python pcap/SCTP-DATA carver + the codec decode,
so it needs no privilege. Verified on a synthetic pcap: a wrapped RIC_INDICATION is
recovered byte-exact and decoded. `tshark` is not required (tcpdump is enough); if the
loopback link-layer is unusual, capture with tshark instead.

## Scope / next

Current field edit: `RANfunctionID` in a `RICindication` (the unchecked-reference /
`sm_plugin_ric` class). More per-message field edits are added the same way (navigate the
decoded struct, set the field). Remaining integration is engineering, not feasibility:
feed a produced variant to the existing testbed transport, and let the orchestrator confirm.
