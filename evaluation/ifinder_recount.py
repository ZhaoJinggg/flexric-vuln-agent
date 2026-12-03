#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Canonical iFinder-ALIGNED recount of the skill ledger.

Single source of truth for "how many distinct vulnerabilities did we confirm", using
iFinder's own rules (USENIX Sec '26) -- faithful, NOT stricter:

  Stage A  ATTRIBUTION (per candidate)  -- iFinder Sec 5.2
    A confirmed PoC is a TRUE POSITIVE unless its crash lands on a PRIOR, UNRELATED bug
    on the execution path ("a real yet unintended vulnerability located prior to the
    target flaw"). That is the ONLY false positive. Therefore:
      * a crash at the predicted site/function                      -> TP
      * a crash at the candidate's own DOWNSTREAM sink (e.g. an unknown-id lookup that
        aborts in the shared rb_tree, one frame below the handler)  -> TP  (same bug)
      * a bare SIGSEGV with no captured site line                   -> TP  (iFinder would
        read the core dump; absent evidence of a DIFFERENT site we do not penalise it)
      * a crash at a listed INCIDENTAL/starter site unrelated to the candidate -> FP
    INCIDENTAL_SITES is the curated prior-unrelated-bug blocklist (empty for this ledger:
    it was built AFTER crash-site screening, so no shared-starter incidentals remain).
      measurement TP iff MeasurementOracle confirmed; mino TP iff MINO confirmed.

  Stage B  DE-DUPLICATION TO DISTINCT VULNERABILITIES  -- iFinder Sec 3
    A vulnerability is its FAILURE POINT, not its triggering message. Key by the observed
    crash site; if a crash produced no site line, fall back to the candidate's EXPECTED
    site (what the DA/VA localized) -- never inflate with per-candidate keys.
      crash TP        -> key = observed crash_site, else predicted_site, else func
      measurement TP  -> key = "measurement:<pattern>"   mino TP -> key = "mino:non_interference"
    (A coarser flaw-class rollup is reported too, as secondary context only -- the
    headline distinct count is per failure point, exactly as iFinder's 84.)

  RECALL (ground-truth CVE): reproduced iff some Stage-A TP carries that CVE id -- the
    report corresponds to the ground-truth vulnerability (iFinder's TP accounting). We do
    NOT additionally require an exact own-site line (that was stricter than iFinder).

  PROVENANCE SPLIT:
    clean_room_sim : candidate_id contains "-SIM-" (last night's answer-free 8-pattern
                     discovery sweep; _cr_stash.sh stashed ground_truth + harnesses +
                     results/, kept patterns.yaml). folded_in : everything else (earlier /
                     dedicated PoCs re-run via the skill), reported separately -- the
                     clean-room number must not be merged with the API pipeline benchmark.

Read-only, stdlib only. Reads skill_ledger.json, writes results/ifinder_recount.json.
Usage:  python3 agent_pipeline/evaluation/ifinder_recount.py
"""
from __future__ import annotations

import json
import re
from collections import OrderedDict, Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
LEDGER = RESULTS / "skill_ledger.json"
OUT = RESULTS / "ifinder_recount.json"

GROUND_TRUTH_CVES = [
    "CVE-2026-37225", "CVE-2026-37226", "CVE-2024-34034", "CVE-2026-37221",
    "CVE-2026-37230", "CVE-2026-37233", "CVE-2026-37234", "CVE-2026-37235",
]

# Curated prior-unrelated-bug / shared-starter crash sites (iFinder Sec 5.2 FP). A crash
# here, for a candidate NOT about that bug, is an incidental FP. Empty for this ledger.
INCIDENTAL_SITES: set[str] = set()

# ----- Autonomy axis (curated) -------------------------------------------------------------
# Which ground-truth CVEs the AUTOMATED pipeline confirms WITHOUT a dedicated multi-step
# hand-built harness. DISTINCT from the answer-free discovery-sweep recall (CLEAN_ROOM_ONLY):
# a CVE can sit outside the 8-pattern sweep yet still be confirmed autonomously (e.g.
# CVE-2026-37230, an automated single-message crash PoC at plugin_ric.c:204 via the codec
# bridge). Hand-built = the pipeline cannot reach it without a human-written stateful scenario.
AUTONOMOUS_CVES = ["CVE-2026-37221", "CVE-2026-37225", "CVE-2026-37230",
                   "CVE-2024-34034", "CVE-2026-37233", "CVE-2026-37235"]
HANDBUILT_CVES = ["CVE-2026-37226", "CVE-2026-37234"]
AUTONOMY_RATIONALE = {
    "CVE-2026-37226": "needs a prior E42 Setup to reach msg_handler_iapp.c:343; the single-"
                      "message PoC aborts at the preceding assert :342 -> hand-built.",
    "CVE-2026-37234": "residual-state: needs a reconnect/second-setup sequence + residual "
                      "oracle -> hand-built.",
    "CVE-2026-37230": "single-message crash, confirmed autonomously at plugin_ric.c:204 via "
                      "the codec bridge (outside the 8-pattern sweep, still automated).",
}


def _norm_flaw(assertion: str, key: str) -> str:
    """Coarse flaw-class key (secondary): the failed invariant, stripped of the quoted
    reason and digits, so the unimplemented-decoder family collapses to one."""
    if not assertion:
        return "segv@" + (key.split(":")[0] if key else "unknown")
    a = assertion.lower()
    a = re.sub(r'"[^"]*"', "", a)
    a = re.sub(r"'[^']*'", "", a)
    a = re.sub(r"\d+", "N", a)
    a = re.sub(r"\s+", " ", a).strip(" &|")
    return a or ("flaw@" + (key.split(":")[0] if key else "unknown"))


def _predicted_site(v: dict) -> str:
    ps = v.get("predicted_site") or ""
    if ps:
        return ps
    lst = v.get("predicted_sites") or []
    return lst[0] if lst else ""


def classify(entry: dict) -> dict:
    """Apply Stage A (iFinder-aligned) to one ledger entry; tag provenance."""
    v = entry.get("verdict", {}) or {}
    route = entry.get("route") or v.get("route") or ""
    cid = entry.get("candidate_id", "")
    cve = entry.get("ground_truth_cve")
    crash_site = v.get("crash_site") or ""
    crash_func = v.get("crash_func") or ""
    assertion = v.get("assertion") or ""
    pred_site = _predicted_site(v)

    if route == "crash":
        crashed = bool(v.get("crashed"))
        if not crashed:
            status = "not_crashed"
        elif crash_site and crash_site in INCIDENTAL_SITES:
            status = "fp_incidental"       # crash at a PRIOR unrelated bug (iFinder Sec 5.2)
        else:
            status = "confirmed_tp"        # real abort = this candidate's flaw (TP)
        # distinct failure point: observed site, else the expected (predicted) site, else func
        finding_key = crash_site or pred_site or (f"func:{crash_func}" if crash_func else f"cand:{cid}")
        flaw_key = _norm_flaw(assertion, finding_key)
    else:
        status = "confirmed_tp" if bool(v.get("confirmed")) else "not_confirmed"
        finding_key = flaw_key = (f"measurement:{entry.get('pattern_id','')}" if route == "measurement"
                                  else "mino:non_interference" if route == "mino" else f"other:{cid}")

    return {
        "candidate_id": cid, "pattern_id": entry.get("pattern_id", ""), "route": route,
        "status": status, "tp": status == "confirmed_tp", "ground_truth_cve": cve,
        "crash_site": crash_site, "predicted_site": pred_site, "crash_func": crash_func,
        "site_matched": bool(v.get("site_matched")), "func_matched": bool(v.get("func_matched")),
        "finding_key": finding_key, "flaw_key": flaw_key,
        "provenance": "clean_room_sim" if "-SIM-" in cid else "folded_in",
    }


def rep_strict(reproduced, mino_cves) -> int:
    return max(0, len(reproduced) - max(0, len(mino_cves) - 1))


def summarize(rows: list[dict]) -> dict:
    tps = [r for r in rows if r["tp"]]
    status_counts = Counter(r["status"] for r in rows)
    findings, flaws = OrderedDict(), OrderedDict()
    for r in tps:
        findings.setdefault(r["finding_key"], []).append(r["candidate_id"])
        flaws.setdefault(r["flaw_key"], []).append(r["candidate_id"])
    crash_f = OrderedDict((k, v) for k, v in findings.items()
                          if not k.startswith(("measurement:", "mino:", "other:")))
    noncrash_f = OrderedDict((k, v) for k, v in findings.items()
                             if k.startswith(("measurement:", "mino:", "other:")))
    reproduced = OrderedDict()
    for r in tps:
        if r["ground_truth_cve"]:
            reproduced.setdefault(r["ground_truth_cve"], []).append(r["candidate_id"])
    missed = [c for c in GROUND_TRUTH_CVES if c not in reproduced]
    mino_cves = sorted({r["ground_truth_cve"] for r in tps
                        if r["route"] == "mino" and r["ground_truth_cve"]})
    return {
        "entries": len(rows),
        "stageA": dict(status_counts),
        "attributed_tp_total": len(tps),
        "attributed_tp_by_route": dict(Counter(r["route"] for r in tps)),
        "fp_incidental": [r["candidate_id"] for r in rows if r["status"] == "fp_incidental"],
        "distinct_findings_total": len(findings),
        "distinct_crash_sites": len(crash_f),
        "distinct_noncrash_mechanisms": len(noncrash_f),
        "distinct_flaw_classes_secondary": len(flaws),
        "crash_sites": {k: {"n": len(v), "candidates": v} for k, v in crash_f.items()},
        "noncrash_mechanisms": {k: {"n": len(v), "candidates": v} for k, v in noncrash_f.items()},
        "recall": {
            "reproduced": sorted(reproduced),
            "reproduced_count": f"{len(reproduced)}/{len(GROUND_TRUTH_CVES)}",
            "missed": missed,
            "mino_shared_run": mino_cves,
            "strict_independent_count": f"{rep_strict(reproduced, mino_cves)}/{len(GROUND_TRUTH_CVES)}",
        },
    }


def _block(title: str, s: dict, lines: list[str]) -> None:
    lines += [
        "-" * 76, title, "-" * 76,
        f"  entries {s['entries']}   Stage A: {s['stageA']}   (FP = prior-unrelated-bug only)",
        f"  attributed TP: {s['attributed_tp_total']}  {s['attributed_tp_by_route']}",
        f"  Stage B distinct findings: {s['distinct_findings_total']}  "
        f"({s['distinct_crash_sites']} crash sites + {s['distinct_noncrash_mechanisms']} mechanisms)   "
        f"[flaw-class rollup, secondary: {s['distinct_flaw_classes_secondary']}]",
    ]
    for k, v in s["crash_sites"].items():
        if v["n"] > 1:
            lines.append(f"      merged {k} <- {v['n']}x {v['candidates']}")
    for k, v in s["noncrash_mechanisms"].items():
        lines.append(f"      {k} <- {v['n']}x {v['candidates']}")
    rc = s["recall"]
    lines += [f"  Recall reproduced {rc['reproduced_count']}  {rc['reproduced']}",
              f"         missed {rc['missed']}   strict (MINO {rc['mino_shared_run']} once) "
              f"{rc['strict_independent_count']}"]


def main() -> None:
    rows = [classify(e) for e in json.loads(LEDGER.read_text(encoding="utf-8"))]
    clean = [r for r in rows if r["provenance"] == "clean_room_sim"]
    folded = [r for r in rows if r["provenance"] == "folded_in"]
    allm, cln = summarize(rows), summarize(clean)
    rep = {
        "source": "skill_ledger.json",
        "rule": ("iFinder-aligned (Sec 5.2 + Sec 3): a real crash is a TP unless it lands on "
                 "a PRIOR unrelated bug; distinct vuln = distinct failure point; recall = CVE "
                 "has a confirming TP. Not stricter than iFinder."),
        "folded_in_candidates": [{"cid": r["candidate_id"], "cve": r["ground_truth_cve"]} for r in folded],
        "ALL_ledger": allm,
        "CLEAN_ROOM_ONLY": summarize(clean),
        "FOLDED_IN_ONLY": summarize(folded),
        "autonomy_axis": {
            "automated_confirmed": f"{len(AUTONOMOUS_CVES)}/{len(GROUND_TRUTH_CVES)}",
            "hand_built": f"{len(HANDBUILT_CVES)}/{len(GROUND_TRUTH_CVES)}",
            "automated_cves": AUTONOMOUS_CVES,
            "hand_built_cves": HANDBUILT_CVES,
            "rationale": AUTONOMY_RATIONALE,
            "note": ("Distinct from CLEAN_ROOM_ONLY (the answer-free discovery-sweep recall). "
                     "This axis classifies each ground-truth CVE by whether the AUTOMATED "
                     "pipeline confirms it without a dedicated multi-step hand-built harness. "
                     "CVE-2026-37230 is automated (codec-bridge crash at plugin_ric.c:204) "
                     "though it sits outside the sweep; only 37226 and 37234 are hand-built. "
                     "This 6/2 split is the headline the paper uses."),
        },
        "headline": {
            "all_ledger": (f"{allm['attributed_tp_total']} confirmed -> "
                           f"{allm['distinct_findings_total']} distinct findings; "
                           f"recall {allm['recall']['reproduced_count']} "
                           f"(strict {allm['recall']['strict_independent_count']})"),
            "clean_room_only": (f"{cln['attributed_tp_total']} confirmed -> "
                                f"{cln['distinct_findings_total']} distinct findings "
                                f"({cln['distinct_crash_sites']} crash sites + "
                                f"{cln['distinct_noncrash_mechanisms']} mechanisms); "
                                f"recall {cln['recall']['reproduced_count']} "
                                f"(strict {cln['recall']['strict_independent_count']})"),
        },
    }
    OUT.write_text(json.dumps(rep, indent=2), encoding="utf-8")

    lines = ["=" * 76, "iFinder-ALIGNED RECOUNT  (skill_ledger.json)  -- faithful, not stricter",
             "=" * 76,
             f"ledger {len(rows)}   clean_room_sim {len(clean)}   folded_in {len(folded)} "
             f"= {[r['candidate_id'] for r in folded]}", ""]
    _block("ALL LEDGER (clean-room sweep + folded-in PoCs)", allm, lines)
    lines.append("")
    _block("CLEAN-ROOM ONLY (last night's answer-free sweep)", cln, lines)
    lines += ["", f"Wrote {OUT}"]
    print("\n".join(lines))


if __name__ == "__main__":
    main()
