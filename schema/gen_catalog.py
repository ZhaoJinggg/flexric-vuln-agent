"""Generate a message x IE catalog from FlexRIC's E2AP / E42 ASN.1 grammars.

This is our analogue of iFinder's generated schema knowledge base: instead of a
hand-written entry_points.yaml, we parse the actual ASN.1 definitions that FlexRIC
compiles, and emit the full message x IE audit space. The Discovery agent then
receives this as a COVERAGE MAP and must audit every (message, IE) pair, the same
way iFinder's DA is handed a generated coverage map.

Source (not redistributed; cite in the report):
  <flexric>/src/lib/e2ap/v2_03/ie/e2ap_v2_03.asn    (E2AP v2.03)
  <flexric>/src/lib/e2ap/v2_03/ie/e42ap_v2_03.asn   (E42, FlexRIC-private extension)

Usage:
  python -m agent_pipeline.schema.gen_catalog \\
      --asn '\\\\wsl.localhost\\Ubuntu-22.04\\home\\jacob\\src\\flexric\\src\\lib\\e2ap\\v2_03\\ie\\e2ap_v2_03.asn' \\
            '\\\\wsl.localhost\\Ubuntu-22.04\\home\\jacob\\src\\flexric\\src\\lib\\e2ap\\v2_03\\ie\\e42ap_v2_03.asn' \\
      --out agent_pipeline/config/message_ie_catalog.json
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

# Subscription-flow messages that define the first-stage scope (request, response,
# indication/report, deletion) on both the E2 and E42 paths. Everything is catalogued;
# this tag just marks which messages Discovery must audit for this project.
SUBSCRIPTION_FLOW = {
    "RICsubscriptionRequest", "RICsubscriptionResponse", "RICsubscriptionFailure",
    "RICsubscriptionDeleteRequest", "RICsubscriptionDeleteResponse",
    "RICsubscriptionDeleteFailure", "RICsubscriptionDeleteRequired",
    "RICindication",
    "E42RICsubscriptionRequest", "E42RICsubscriptionDeleteRequest",
    "E42setupRequest", "E2setupRequest",
}


def _strip_comments(text: str) -> str:
    """Drop ASN.1 '-- ... (end of line)' comments."""
    out = []
    for line in text.splitlines():
        i = line.find("--")
        out.append(line if i < 0 else line[:i])
    return "\n".join(out)


def _id_map(text: str) -> dict[str, int]:
    """id-<Name> ProtocolIE-ID ::= N  ->  {id-<Name>: N}."""
    return {
        m.group(1): int(m.group(2))
        for m in re.finditer(r"(id-[\w-]+)\s+ProtocolIE-ID\s*::=\s*(\d+)", text)
    }


def _brace_block(text: str, open_idx: int) -> str:
    """Return the text inside the brace-balanced block whose '{' is at open_idx."""
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i]
    return text[open_idx + 1 :]


def parse_asn(asn_text: str) -> tuple[dict[str, list[dict]], dict[str, int]]:
    """Parse one ASN.1 file into {message: [ie,...]} and the IE-id map."""
    text = _strip_comments(asn_text)
    idmap = _id_map(text)
    messages: dict[str, list[dict]] = {}
    # Match a message IE container: "<Name>-IEs" (e.g. RICsubscriptionRequest-IEs) OR
    # "<Name>IEs" without a hyphen (e.g. E2setupRequestIEs). Item-level containers use
    # "...ItemIEs"; exclude them so only protocol messages are catalogued.
    for m in re.finditer(r"([A-Za-z][\w-]*?)-?IEs\s+E2AP-PROTOCOL-IES\s*::=\s*\{", text):
        name = m.group(1)
        if name.endswith("Item"):
            continue  # item-level IE container, not a protocol message
        block = _brace_block(text, m.end() - 1)
        ies: list[dict] = []
        for ie in re.finditer(
            r"\{\s*ID\s+(id-[\w-]+)\s+CRITICALITY\s+\w+\s+TYPE\s+([\w-]+)\s+PRESENCE\s+(\w+)",
            block,
        ):
            ie_name = ie.group(1)
            ies.append(
                {
                    "ie": ie_name,
                    "id": idmap.get(ie_name),
                    "type": ie.group(2),
                    "presence": ie.group(3),
                }
            )
        # Last-definition-wins if a name appears in both files (E42 re-uses E2AP IEs).
        messages[name] = ies
    return messages, idmap


def build_catalog(asn_paths: list[str]) -> dict:
    merged_msgs: dict[str, list[dict]] = {}
    merged_ids: dict[str, int] = {}
    sources: list[str] = []
    for p in asn_paths:
        text = Path(p).read_text(encoding="utf-8", errors="replace")
        msgs, ids = parse_asn(text)
        merged_msgs.update(msgs)
        merged_ids.update(ids)
        sources.append(p)
    audit_pairs = sum(len(v) for v in merged_msgs.values())
    return {
        "generated_from": sources,
        "counts": {
            "messages": len(merged_msgs),
            "ie_ids": len(merged_ids),
            "message_ie_pairs": audit_pairs,
            "subscription_flow_messages": sum(
                1 for k in merged_msgs if k in SUBSCRIPTION_FLOW
            ),
        },
        "subscription_flow": sorted(k for k in merged_msgs if k in SUBSCRIPTION_FLOW),
        "messages": merged_msgs,
        "ie_ids": merged_ids,
        "note": (
            "Auto-generated message x IE audit space from FlexRIC's E2AP/E42 ASN.1. "
            "Discovery must audit every (message, IE) pair in the subscription_flow set "
            "and report coverage, as iFinder's DA does with its generated coverage map."
        ),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--asn", nargs="+", required=True, help="ASN.1 grammar file paths")
    ap.add_argument(
        "--out",
        default=str(Path(__file__).resolve().parent.parent / "config" / "message_ie_catalog.json"),
    )
    args = ap.parse_args()
    catalog = build_catalog(args.asn)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(catalog, indent=2), encoding="utf-8")
    c = catalog["counts"]
    print(
        f"catalog -> {out}\n"
        f"  messages={c['messages']} ie_ids={c['ie_ids']} "
        f"msg_ie_pairs={c['message_ie_pairs']} "
        f"subscription_flow_msgs={c['subscription_flow_messages']}"
    )


if __name__ == "__main__":
    main()
