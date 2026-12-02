# Vendored E2AP codec (XER-enabled)

Generated C codec for the outer **E2AP PDU**, regenerated **with XER (XML) support** so any
field can be edited as text (see `../e2ap_xer_tool.c` and `codec.py`'s XER API).

## Why vendored

FlexRIC's own shipped E2AP codec (`flexric/src/lib/e2ap/v2_03/ie/asn/`) was generated
**binary-only** (`-no-gen-XER` effectively — no XER/JER functions), so it cannot dump or parse
XML. We regenerate a *separate* codec here (used only by our tooling; the RIC keeps its own)
that has **aligned PER + XER**, and check it in so the tool builds **without asn1c at runtime**.

## Provenance (how to regenerate)

- Compiler: **velichkov/asn1c** (`git clone https://github.com/velichkov/asn1c`, build in place).
  The apt `asn1c` 0.9.28 cannot parse the E2AP information-object-set grammar; vlm/asn1c master
  only emits *unaligned* PER (E2AP needs *aligned* PER). velichkov is the O-RAN fork with both.
- Source grammar: `flexric/src/lib/e2ap/v2_03/ie/e2ap_v2_03.asn` (standard E2AP; the `e42ap`
  variant duplicates CHOICE members and does not compile).
- Command:
  ```
  asn1c -gen-PER -fcompound-names -findirect-choice -fno-include-deps -S <skeletons> e2ap_v2_03.asn
  ```
  (`-gen-PER` emits both aligned + unaligned; XER/BER are on by default.) Then drop
  `converter-example.c` (its `main()`).

Round-trip verified: a captured RIC_INDICATION decodes PER→XER→PER **byte-exact**, and an
out-of-range field edit (e.g. `RANfunctionID` = 9999, outside `INTEGER(0..4095)`) is rejected.

Attribution: the decode→edit→re-encode technique is ORANClaw's (WiSec '26); we use the open
velichkov/asn1c XER path instead of its commercial binary-JSON codec. This codec is borrowed
plumbing, not a contribution.
