"""Honest precision/recall report with distinct-crash-site de-duplication.

Read-only over results_full.json, precision_eval.json and ground_truth.yaml.
Writes results/precision_report.json.  Does not run the pipeline.

Usage: py -3 agent_pipeline/evaluation/precision_report.py
"""

from __future__ import annotations

import json
from collections import Counter, OrderedDict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
GT_PATH = ROOT / "config" / "ground_truth.yaml"
OUT = RESULTS / "precision_report.json"


def load_json(p: Path):
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def match_cve(pattern_id, entry_point, function_name, gt):
    """Same heuristic as harness._match_candidate_to_cve (replicated so this
    script has no dependency on the anthropic SDK / agent imports)."""
    for cve in gt:
        if pattern_id != cve.get("pattern"):
            continue
        e = cve.get("entry_point", "")
        if e and (e in entry_point or entry_point in e):
            return cve["id"]
        if e and e in function_name:
            return cve["id"]
    return None


def finding_key(r):
    """Distinct-finding key: observed crash site if any; otherwise the
    verdict class plus the shared observation text (non-crash PoCs have no
    crash site, so an identical observation counts as the same finding)."""
    if r.get("crash_site"):
        return f"crash@{r['crash_site']}"
    ev = (r.get("evidence") or "").strip().splitlines()
    sig = ev[0][:90] if ev else ""
    return f"{r.get('verdict_type')}:{sig}"


def main():
    cands = load_json(RESULTS / "results_full.json")
    pe_path = RESULTS / "precision_eval.json"
    pe = {x["candidate_id"]: x for x in load_json(pe_path)} if pe_path.exists() else {}
    with open(GT_PATH, encoding="utf-8") as f:
        gt = yaml.safe_load(f).get("cves", [])

    rows = []
    for c in cands:
        e = pe.get(c["candidate_id"], {})
        # precision_eval.json is the later, authoritative verdict when present
        rows.append({
            "candidate_id": c["candidate_id"],
            "pattern_id": c.get("pattern_id", ""),
            "entry_point": c.get("entry_point", "") or "",
            "function_name": c.get("function_name", "") or "",
            "confirmed": bool(e.get("confirmed", c.get("confirmed", False))),
            "verdict_type": e.get("verdict_type", c.get("verdict_type")),
            "crash_site": e.get("crash_site") or c.get("crash_site") or "",
            "exact_path": bool(e.get("exact_path", False)),
            "evidence": e.get("evidence", ""),
        })

    n = len(rows)
    conf = [r for r in rows if r["confirmed"]]
    sites = OrderedDict()
    for r in conf:
        sites.setdefault(finding_key(r), []).append(r)
    crash_sites = OrderedDict((k, v) for k, v in sites.items() if k.startswith("crash@"))
    noncrash = OrderedDict((k, v) for k, v in sites.items() if not k.startswith("crash@"))

    pat = OrderedDict()
    for r in rows:
        d = pat.setdefault(r["pattern_id"], {"candidates": 0, "confirmed": 0, "keys": set()})
        d["candidates"] += 1
        if r["confirmed"]:
            d["confirmed"] += 1
            d["keys"].add(finding_key(r))
    pattern_table = {k: {"candidates": v["candidates"], "confirmed": v["confirmed"],
                         "distinct_findings": len(v["keys"])} for k, v in pat.items()}

    # Harness-style TP/FP/FN, treating confirmed candidates as the passed set.
    matched = Counter()
    tp = fp = 0
    for r in conf:
        m = match_cve(r["pattern_id"], r["entry_point"], r["function_name"], gt)
        if m:
            tp += 1
            matched[m] += 1
        else:
            fp += 1
    gt_ids = [c["id"] for c in gt]
    missed = [i for i in gt_ids if i not in matched]
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = len(matched) / len(gt_ids) if gt_ids else 0.0

    note = ("Candidate-level counts overstate distinct bugs: many candidates are "
            "different call sites that reach the same sink and were confirmed by "
            "one shared PoC, so they crash at the same observed site (or show the "
            "same non-crash observation). Pattern-class mapping, not exact-path "
            "reproduction, means a confirmation shows the bug class is reachable, "
            "not that each candidate is an independent vulnerability.")

    rep = {
        "n_candidates": n,
        "raw_confirmed": len(conf),
        "raw_confirmed_by_verdict": dict(Counter(r["verdict_type"] for r in conf)),
        "distinct_findings_total": len(sites),
        "distinct_crash_sites": len(crash_sites),
        "crash_confirmations": sum(len(v) for v in crash_sites.values()),
        "crash_sites": {k: {"n_candidates": len(v),
                            "candidate_ids": [r["candidate_id"] for r in v]}
                        for k, v in crash_sites.items()},
        "noncrash_distinct_observations": {
            k: {"n_candidates": len(v), "candidate_ids": [r["candidate_id"] for r in v]}
            for k, v in noncrash.items()},
        "exact_path_confirmations": sum(1 for r in conf if r["exact_path"]),
        "per_pattern": pattern_table,
        "harness_style_candidate_level": {
            "tp": tp, "fp": fp, "fn": len(missed),
            "precision": round(prec, 4), "recall": round(rec, 4),
            "ground_truth_total": len(gt_ids),
            "ground_truth_matched": sorted(matched),
            "ground_truth_missed": missed,
            "note": "TP counts candidates (many per CVE); recall counts distinct CVEs."},
        "note": note,
    }
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(rep, f, indent=2)

    L = ["=" * 72,
         "HONEST PRECISION / RECALL REPORT (distinct-site de-duplication)",
         "=" * 72,
         f"Candidates                           : {n}",
         f"Raw confirmed (candidate level)      : {len(conf)}  {rep['raw_confirmed_by_verdict']}",
         f"Exact-path confirmations             : {rep['exact_path_confirmations']}",
         f"Distinct crash sites (crash verdicts): {len(crash_sites)} "
         f"(from {rep['crash_confirmations']} crash confirmations)"]
    for k, v in crash_sites.items():
        L.append(f"    {k:<34} <- {len(v)} candidate(s)")
    L.append(f"Distinct non-crash observations      : {len(noncrash)} "
             f"(from {sum(len(v) for v in noncrash.values())} confirmations)")
    for k, v in noncrash.items():
        L.append(f"    {k[:62]:<62} <- {len(v)}")
    L.append(f"Distinct findings overall            : {len(sites)}  (vs raw {len(conf)})")
    L.append("")
    L.append("Per-pattern breakdown")
    L.append(f"  {'pattern_id':<30}{'cands':>6}{'confirmed':>11}{'distinct':>10}")
    for k, v in pattern_table.items():
        L.append(f"  {k:<30}{v['candidates']:>6}{v['confirmed']:>11}{v['distinct_findings']:>10}")
    L.append(f"  {'TOTAL (distinct is global)':<30}{n:>6}{len(conf):>11}{len(sites):>10}")
    L.append("")
    h = rep["harness_style_candidate_level"]
    L.append("Harness-style metrics on confirmed candidates (candidate level)")
    L.append(f"  TP={h['tp']} FP={h['fp']} FN={h['fn']}  precision={prec:.1%}  "
             f"recall={rec:.1%} ({len(matched)}/{len(gt_ids)} CVEs)")
    L.append(f"  matched: {', '.join(h['ground_truth_matched']) or '-'}")
    L.append(f"  missed : {', '.join(missed) or '-'}")
    L.append("")
    L.append("Note: " + note)
    print("\n".join(L))


if __name__ == "__main__":
    main()
