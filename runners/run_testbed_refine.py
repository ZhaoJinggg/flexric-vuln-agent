"""Per-candidate exploitation driver with the iFinder-style refine loop.

Replaces the class-template mapping in ``run_testbed.py``. For each candidate this
runs the real compile -> run -> confirm -> refine loop (``ExploitationAgent.
exploit_candidate``): a fresh RIC per attempt, Layer-1 crash detection, Layer-2
strict LogJudge for non-crash signals, and PoC revision fed by compile errors /
runtime logs. No class-mapping, no stdout-string confirmation.

It writes a per-candidate results file and an honest ledger whose counts come ONLY
from real per-candidate runs:
  - real_crash     : CrashDetector fired AND the evidence maps to the candidate's
                     own site (exact_path).
  - class_crash    : a crash fired but at another site of the same pattern class.
  - state_confirmed: LogJudge confirmed a non-crash effect with a quoted RIC log line.
  - unconfirmed    : neither layer fired within the attempt budget.

Usage:
    python -m agent_pipeline.run_testbed_refine --source /home/jacob/src/flexric \\
        [--candidates results/results_full.json] [--only MIV-005,cfcc2d3f] \\
        [--max-candidates N] [--iterations 3]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from agent_pipeline.agents.base import Candidate
from agent_pipeline.agents.exploitation import ExploitationAgent, ExploitOutcome
from agent_pipeline.agents.oracle import LogJudge
from agent_pipeline.confirmation.measurement_oracle import MeasurementOracle
from agent_pipeline.confirmation.crash_detector import CrashDetector
from agent_pipeline.testbed.runner import TestbedRunner

DEFAULT_CANDIDATES = Path(__file__).resolve().parent.parent / "results" / "results_full.json"
DEFAULT_OUT = Path(__file__).resolve().parent.parent / "results" / "results_refine.json"
DEFAULT_LEDGER = Path(__file__).resolve().parent.parent / "results" / "honest_ledger_refine.json"


def _load_candidates(path: Path) -> list[Candidate]:
    with open(path, encoding="utf-8") as f:
        raw = json.load(f)
    out: list[Candidate] = []
    for r in raw:
        out.append(
            Candidate(
                candidate_id=r.get("candidate_id", ""),
                pattern_id=r.get("pattern_id", ""),
                entry_point=r.get("entry_point", ""),
                file_path=r.get("file_path", ""),
                function_name=r.get("function_name", ""),
                description=r.get("description", ""),
                feasible=r.get("feasible"),
                verdict_type=r.get("verdict_type", ""),
                matched_cve=r.get("matched_cve"),
            )
        )
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source", required=True,
        help="FlexRIC source path the TESTBED uses to compile/run (WSL path, e.g. "
             "/home/jacob/src/flexric)",
    )
    parser.add_argument(
        "--agent-source", default="",
        help="Path the refine AGENT's read_file/grep tools use to inspect the codec. "
             "These tools run on the host filesystem, so when the driver runs on Windows "
             "while the testbed is in WSL, pass the UNC path, e.g. "
             r"\\wsl.localhost\Ubuntu-22.04\home\jacob\src\flexric . "
             "Defaults to --source (correct when the driver itself runs inside WSL).",
    )
    parser.add_argument("--candidates", default=str(DEFAULT_CANDIDATES))
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    parser.add_argument("--ledger", default=str(DEFAULT_LEDGER))
    parser.add_argument("--only", default="", help="comma-separated candidate IDs to run")
    parser.add_argument("--max-candidates", type=int, default=0, help="0 = no limit")
    parser.add_argument("--iterations", type=int, default=3)
    parser.add_argument("--model", default="claude-opus-4-5-20251101")
    parser.add_argument("--poc-timeout", type=int, default=15)
    parser.add_argument(
        "--poc-mode", choices=["llm", "template", "hybrid"], default="hybrid",
        help="llm = LLM generates PoCs; template = existing templates; "
             "hybrid = LLM first, template fallback (default)",
    )
    args = parser.parse_args()

    candidates = _load_candidates(Path(args.candidates))
    # Only feasible candidates are exploited (iFinder: EA runs on VA-feasible).
    candidates = [c for c in candidates if c.feasible or c.feasible is None]
    if args.only:
        wanted = {s.strip() for s in args.only.split(",") if s.strip()}
        candidates = [c for c in candidates if c.candidate_id in wanted]
    if args.max_candidates > 0:
        candidates = candidates[: args.max_candidates]

    print(f"Exploiting {len(candidates)} candidate(s); iterations={args.iterations}")

    runner = TestbedRunner(flexric_src=args.source, poc_timeout=args.poc_timeout)
    detector = CrashDetector()
    judge = LogJudge(model=args.model)
    measurement_oracle = MeasurementOracle()
    agent_source = args.agent_source or args.source
    ea = ExploitationAgent(
        source_dir=agent_source, max_refinements=args.iterations, model=args.model,
        poc_mode=args.poc_mode,
    )

    outcomes: list[ExploitOutcome] = []
    for i, cand in enumerate(candidates, 1):
        print(f"\n[{i}/{len(candidates)}] {cand.candidate_id} ({cand.pattern_id})")
        outcome = ea.exploit_candidate(
            cand, runner=runner, detector=detector, judge=judge,
            measurement_oracle=measurement_oracle,
            max_iterations=args.iterations,
        )
        outcomes.append(outcome)
        print(
            f"    -> confirmed={outcome.confirmed} type={outcome.verdict_type} "
            f"exact_path={outcome.exact_path} attempts={outcome.attempts}"
        )
        if outcome.poc_provenance:
            print(f"    poc_provenance: {outcome.poc_provenance}")
        if outcome.evidence:
            print(f"    evidence: {outcome.evidence[:160]}")

    # Honest ledger from real per-candidate runs only.
    crashes = [o for o in outcomes if o.verdict_type == "crash"]
    exact = [o for o in crashes if o.exact_path]
    site_unmapped = [o for o in crashes if not o.exact_path]
    state_ok = [o for o in outcomes if o.verdict_type == "state_change" and o.confirmed]
    dos_ok = [o for o in outcomes if o.verdict_type == "dos" and o.confirmed]
    unconfirmed = [o for o in outcomes if not o.confirmed]
    distinct_sites = sorted({o.crash_site for o in crashes if o.crash_site})

    ledger = {
        "n_candidates": len(outcomes),
        "evidence_type_counts": {
            "real_crash": len(crashes),
            "state_confirmed_by_oracle": len(state_ok),
            "dos_confirmed_by_measurement": len(dos_ok),
            "unconfirmed": len(unconfirmed),
        },
        "real_crash_ids": sorted(o.candidate_id for o in crashes),
        "distinct_crash_sites": distinct_sites,
        "exact_path_mapped": {
            "count": len(exact),
            "ids": sorted(o.candidate_id for o in exact),
            "site_unmapped_ids": sorted(o.candidate_id for o in site_unmapped),
        },
        "state_confirmed_ids": sorted(o.candidate_id for o in state_ok),
        "dos_confirmed_ids": sorted(o.candidate_id for o in dos_ok),
        "unconfirmed_ids": sorted(o.candidate_id for o in unconfirmed),
        "poc_provenance_counts": {
            prov: len([o for o in outcomes if o.poc_provenance == prov])
            for prov in sorted({o.poc_provenance for o in outcomes if o.poc_provenance})
        },
        "note": (
            "real_crash = RIC aborted (Layer 1 CrashDetector). "
            "state_confirmed = non-crash effect confirmed by log oracle (Layer 2 "
            "LogJudge) or protocol-response measurement (Layer 3 MeasurementOracle). "
            "dos_confirmed = unbounded resource acceptance confirmed by measurement "
            "(Layer 3). No PoC self-assessment is evidence."
        ),
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(
            [
                {
                    "candidate_id": o.candidate_id,
                    "confirmed": o.confirmed,
                    "verdict_type": o.verdict_type,
                    "exact_path": o.exact_path,
                    "crash_site": o.crash_site,
                    "attempts": o.attempts,
                    "evidence": o.evidence,
                    "refinements": o.refinements,
                    "poc_provenance": o.poc_provenance,
                }
                for o in outcomes
            ],
            f,
            indent=2,
        )
    with open(args.ledger, "w", encoding="utf-8") as f:
        json.dump(ledger, f, indent=2)

    print(f"\n{'='*60}")
    print("HONEST LEDGER (per-candidate refine runs)")
    print(json.dumps(ledger["evidence_type_counts"], indent=2))
    print(f"Results: {out_path}")
    print(f"Ledger:  {args.ledger}")


if __name__ == "__main__":
    main()
