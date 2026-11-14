"""Honest relabeling of testbed results.

The batch testbed run (run_testbed.py) executes 6 PoC templates once each and
maps each result onto all candidates of that pattern class, which inflates the
raw "confirmed" count to 26/26. This script re-derives an HONEST ledger from the
same data:

  * match_type   -- "direct" (PoC exercised this candidate's exact code path)
                    vs "indirect" (a sibling PoC of the same class was reused).
  * evidence_type-- "real_crash"   : a genuine SIGABRT/SIGSEGV with a cited RIC
                                      log line, on this candidate's exact path.
                    "class_crash"  : a PoC of this class crashed the RIC, but
                                      this specific candidate was not itself
                                      triggered (shared crash log).
                    "self_reported": no RIC crash (RIC exit 0); the PoC merely
                                      printed "CONFIRMED" to its own stdout.
  * confirmed    -- redefined: true ONLY for real_crash (exact-path, cited).
  * cve_pattern_class -- the CVE(s) sharing this candidate's pattern (discovery).
  * reproduced_cve    -- a CVE genuinely reproduced by an exact-path crash.

It preserves the raw testbed output to results_full_raw_testbed.json and writes
a machine-readable summary to honest_ledger.json.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results_full.json"
RAW_BACKUP = HERE / "results_full_raw_testbed.json"
LEDGER = HERE / "honest_ledger.json"

# Candidate -> PoC template (copied verbatim from run_testbed.py POC_ASSIGNMENT).
POC_ASSIGNMENT = {
    "cfcc2d3f": "absent_ie",
    "15f65185": "forged_sub_response",
    "MIV-001": "e42_xapp", "MIV-002": "e42_xapp", "MIV-003": "e42_xapp",
    "MIV-004": "e42_xapp", "MIV-005": "duplicate_e2_setup", "MIV-006": "e42_xapp",
    "MOC-001": "e42_xapp", "MOC-002": "e42_xapp", "MOC-003": "e42_xapp",
    "MOC-004": "e42_xapp", "MOC-005": "e42_xapp", "MOC-006": "e42_xapp",
    "UA-001": "unbounded_alloc", "UA-002": "unbounded_alloc", "UA-003": "unbounded_alloc",
    "UA-004": "unbounded_alloc", "UA-005": "unbounded_alloc", "UA-006": "unbounded_alloc",
    "RS-001": "residual_state", "RS-002": "residual_state", "RS-003": "residual_state",
    "RS-004": "residual_state", "RS-005": "residual_state", "RS-006": "residual_state",
}

# The 4 candidates whose exact code path a PoC actually triggered.
DIRECT_MATCH = {"cfcc2d3f", "MIV-005", "MIV-003", "MOC-002"}

# PoC templates that produced a GENUINE RIC crash (SIGABRT with cited log).
# unbounded_alloc and residual_state did NOT crash (RIC exit 0).
CRASHING_TEMPLATES = {"absent_ie", "forged_sub_response", "e42_xapp", "duplicate_e2_setup"}

# CVE(s) that share each pattern class (from ground_truth.yaml) -- discovery level.
PATTERN_CVES = {
    "absent_field": ["CVE-2026-37225"],
    "unchecked_reference": ["CVE-2026-37226", "CVE-2026-37221", "CVE-2026-37230"],
    "missing_identity_validation": ["CVE-2026-37235"],
    "missing_ownership_check": ["CVE-2026-37233"],
    "unbounded_allocation": ["CVE-2024-34034"],
    "residual_state": ["CVE-2026-37234"],
}

# CVEs genuinely reproduced by an exact-path crash (conservative).
# cfcc2d3f: absent-IE decoder assert == the empty/absent mandatory-IE crash class (37225).
# MIV-003 : forged xApp ID -> find_ric_req_map_ric_id assert == forged-identity crash (37235).
# MIV-005 : real crash but at reg_e2_nodes (duplicate E2-node registration) -- NOT one of the
#           8 ground-truth CVEs, so it credits no listed CVE (note it as an incidental crash).
# MOC-002 : same forged-ID map assert as MIV-003 (37235 mechanism, already credited); its own
#           target (37233 cross-xApp deletion) is a silent state change and was NOT reproduced.
REPRODUCED_CVE = {
    "cfcc2d3f": "CVE-2026-37225",
    "MIV-003": "CVE-2026-37235",
}

ALL_CVES = [
    "CVE-2026-37225", "CVE-2026-37226", "CVE-2024-34034", "CVE-2026-37221",
    "CVE-2026-37230", "CVE-2026-37233", "CVE-2026-37234", "CVE-2026-37235",
]


def main() -> None:
    with open(RESULTS, encoding="utf-8") as f:
        cands = json.load(f)

    if not RAW_BACKUP.exists():
        shutil.copyfile(RESULTS, RAW_BACKUP)
        print(f"Preserved raw testbed output -> {RAW_BACKUP.name}")

    discovery_cves: set[str] = set()
    reproduced_cves: set[str] = set()
    counts = {"real_crash": 0, "class_crash": 0, "self_reported": 0}

    for c in cands:
        cid = c["candidate_id"]
        pat = c.get("pattern_id", "")
        tpl = POC_ASSIGNMENT.get(cid, "absent_ie")

        c["match_type"] = "direct" if cid in DIRECT_MATCH else "indirect"

        if cid in DIRECT_MATCH:
            ev = "real_crash"
        elif tpl in CRASHING_TEMPLATES:
            ev = "class_crash"
        else:
            ev = "self_reported"
        c["evidence_type"] = ev
        counts[ev] += 1

        c["confirmed"] = (ev == "real_crash")
        c["honest_status"] = {
            "real_crash": "confirmed_crash",
            "class_crash": "discovered_class_crash_only",
            "self_reported": "discovered_probed_no_crash",
        }[ev]

        cve_class = PATTERN_CVES.get(pat, [])
        c["cve_pattern_class"] = cve_class
        discovery_cves.update(cve_class)

        repro = REPRODUCED_CVE.get(cid)
        c["reproduced_cve"] = repro
        if repro:
            reproduced_cves.add(repro)

    with open(RESULTS, "w", encoding="utf-8") as f:
        json.dump(cands, f, indent=2)

    ledger = {
        "n_candidates": len(cands),
        "evidence_type_counts": counts,
        "honest_confirmed_count": counts["real_crash"],
        "direct_matches": sorted(DIRECT_MATCH),
        "distinct_crash_sites": [
            "e2ap_msg_dec_asn.c:2704 (absent/empty mandatory IE -> decoder assert)",
            "reg_e2_nodes.c:143 len_cca>0 (duplicate E2-node registration)",
            "map_ric_id.c:227 find_ric_req_map_ric_id (forged xApp ID)",
        ],
        "discovery_recall": {
            "reproduced": sorted(discovery_cves),
            "count": f"{len(discovery_cves)}/{len(ALL_CVES)}",
            "caveat": "patterns were seeded from these CVEs (circularity / construct-validity threat)",
        },
        "reproduction_recall": {
            "reproduced": sorted(reproduced_cves),
            "count": f"{len(reproduced_cves)}/{len(ALL_CVES)}",
            "note": (
                "Only crashes on the candidate's exact path that match a listed CVE count. "
                "MIV-005 is a genuine crash but at reg_e2_nodes (duplicate E2-node registration), "
                "which is not one of the 8 ground-truth CVEs. The two state-change CVEs "
                "(37233, 37234) were not reproduced: no RIC-side state oracle; the RIC stayed alive."
            ),
        },
    }
    with open(LEDGER, "w", encoding="utf-8") as f:
        json.dump(ledger, f, indent=2)

    print(json.dumps(ledger, indent=2))


if __name__ == "__main__":
    main()
