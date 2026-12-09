#!/usr/bin/env python3
"""Main entry point for the iFinder-style vulnerability discovery pipeline.

Usage:
    # Run full pipeline
    python -m agent_pipeline.main --source /path/to/flexric --mode full

    # Run evaluation (all four configurations)
    python -m agent_pipeline.main --source /path/to/flexric --mode evaluate

    # Run a single pattern
    python -m agent_pipeline.main --source /path/to/flexric --mode single --pattern absent_field

Requires:
    - ANTHROPIC_API_KEY environment variable set
    - FlexRIC v2.0.0 source code at --source path
    - For exploitation: FlexRIC testbed running
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import yaml

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from .agents.discovery import DiscoveryAgent
from .agents.vetting import VettingAgent
from .agents.exploitation_agentic import AgenticExploitationAgent
from .agents.base import Candidate
from .confirmation.crash_detector import CrashDetector
from .confirmation.state_change_detector import StateChangeDetector
from .evaluation.harness import EvaluationHarness


def load_config(config_dir: str) -> dict:
    """Load all configuration files."""
    config_path = Path(config_dir)

    with open(config_path / "patterns.yaml", encoding="utf-8") as f:
        patterns = yaml.safe_load(f)

    with open(config_path / "entry_points.yaml", encoding="utf-8") as f:
        entry_points = yaml.safe_load(f)

    with open(config_path / "llm_settings.yaml", encoding="utf-8") as f:
        llm_settings = yaml.safe_load(f)

    with open(config_path / "ground_truth.yaml", encoding="utf-8") as f:
        ground_truth = yaml.safe_load(f)

    return {
        "patterns": patterns.get("patterns", []),
        "entry_points": entry_points.get("entry_points", {}),
        "llm": llm_settings,
        "ground_truth": ground_truth.get("cves", []),
    }


def flatten_entry_points(ep_dict: dict) -> list[dict]:
    """Flatten the grouped entry-point dict into a single list."""
    flat = []
    for group in ep_dict.values():
        flat.extend(group)
    return flat


def build_honest_ledger(candidates) -> dict:
    """Honest accounting over the exploited candidates.

    A real crash is counted ONCE per DISTINCT observed assert site; candidates that
    share one PoC and crash at the same site are not separate confirmations. Per
    candidate, exact_path = its recorded file matches the observed crash site.
    """
    import re as _re
    from pathlib import Path as _P

    crashes = [c for c in candidates if c.verdict_type == "crash"]
    state_ok = [c for c in candidates if c.verdict_type == "state_change" and c.confirmed]
    unconfirmed = [c for c in candidates if not c.confirmed]

    def _site(c) -> str:
        if getattr(c, "crash_site", ""):
            return c.crash_site
        m = _re.search(r"([\w.\-]+\.c):(\d+)", c.log_evidence or "")
        return f"{_P(m.group(1)).name}:{m.group(2)}" if m else ""

    def _exact(c, site: str) -> bool:
        if not site or not c.file_path:
            return False
        base = _P(c.file_path).name.lower()
        return base in site.lower() or base.rsplit(".", 1)[0] in site.lower()

    per = []
    for c in crashes:
        s = _site(c)
        per.append((c.candidate_id, s, _exact(c, s)))
    distinct_sites = sorted({s for _, s, _ in per if s})
    exact_ids = sorted(cid for cid, _, ex in per if ex)

    return {
        "summary": {
            "candidates": len(candidates),
            "feasible": sum(1 for c in candidates if c.feasible),
            "candidates_reaching_a_crash": len(crashes),
            "real_distinct_crashes": len(distinct_sites),
            "state_confirmed_by_oracle": len(state_ok),
            "unconfirmed": len(unconfirmed),
        },
        "distinct_crash_sites": distinct_sites,
        "exact_path_mapped_ids": exact_ids,
        "crash_detail": [{"candidate_id": cid, "site": s, "exact_path": ex} for cid, s, ex in per],
        "state_confirmed_ids": sorted(c.candidate_id for c in state_ok),
        "note": (
            "real_distinct_crashes is the honest crash count (one per distinct assert "
            "site); candidates_reaching_a_crash can be larger because several candidates "
            "share one PoC that crashes at the same site. exact_path_mapped = the crash "
            "site matches the candidate's recorded site. No stdout-string confirmation."
        ),
    }


def _apply_agentic_result(c, out: dict) -> None:
    """Write the agentic EA's OBJECTIVE result (derived from the RIC's own output, never
    from a model self-report) onto the candidate so the honest ledger can account for it."""
    c.confirmed = bool(out.get("confirmed"))
    c.attempts = int(out.get("attempts", 0) or 0)
    c.refinements = list(out.get("refinements", []) or [])
    v = out.get("verdict") or {}
    if c.confirmed and v:
        sig = v.get("signal_type", "")
        c.verdict_type = "crash" if sig == "crash" else "state_change"
        c.crash_site = v.get("crash_site", "") or ""
        c.log_evidence = v.get("evidence", "") or ""
        c.exact_path = bool(v.get("site_matched"))
    else:
        c.verdict_type = "not_confirmed"


def run_full_pipeline(
    source_dir: str,
    config: dict,
    model: str = "claude-opus-4-5-20251101",
) -> list[Candidate]:
    """Run the full three-agent pipeline."""
    patterns = config["patterns"]
    entry_points = flatten_entry_points(config["entry_points"])
    testbed_cfg = config["llm"].get("testbed", {})

    print(f"Source directory: {source_dir}")
    print(f"Patterns: {len(patterns)}")
    print(f"Entry points: {len(entry_points)}")
    print(f"Model: {model}")
    print()

    # --- Stage 1: Discovery ---
    print("=" * 60)
    print("STAGE 1: DISCOVERY AGENT")
    print("=" * 60)
    da = DiscoveryAgent(source_dir, model=model)
    all_candidates: list[Candidate] = []

    for i, pattern in enumerate(patterns, 1):
        print(f"\n  Pattern {i}/{len(patterns)}: {pattern['name']}")
        candidates = da.run(pattern, entry_points)
        print(f"  -> Found {len(candidates)} candidates")
        all_candidates.extend(candidates)

    print(f"\nDiscovery total: {len(all_candidates)} candidates")
    print(f"  Tokens: {da.usage.total_tokens:,} (${da.usage.estimated_cost_usd:.2f})")

    # --- Stage 2: Vetting ---
    print("\n" + "=" * 60)
    print("STAGE 2: VETTING AGENT")
    print("=" * 60)
    va = VettingAgent(source_dir, model=model)
    all_candidates = va.run(all_candidates)
    feasible = [c for c in all_candidates if c.feasible]
    print(f"Feasible: {len(feasible)} / {len(all_candidates)}")
    print(f"  Tokens: {va.usage.total_tokens:,} (${va.usage.estimated_cost_usd:.2f})")

    # --- Stage 3: Exploitation (iFinder-faithful agentic EA) ---
    # The MODEL writes/rewrites the PoC; the ORCHESTRATOR runs it on a FRESH RIC each
    # attempt and CONFIRMS from the RIC's own output (L1 crash + crash-site match, L2
    # single-turn LogJudge, L3 MeasurementOracle). The model never self-reports a verdict.
    print("\n" + "=" * 60)
    print("STAGE 3: AGENTIC EXPLOITATION (iFinder-style: model writes, orchestrator confirms)")
    print("=" * 60)

    ea = AgenticExploitationAgent(source_dir, model=model)
    feasible = [c for c in all_candidates if c.feasible]
    if feasible:
        for i, c in enumerate(feasible, 1):
            print(f"  [{i}/{len(feasible)}] {c.candidate_id} ({c.pattern_id})")
            out = ea.exploit(c)
            _apply_agentic_result(c, out)
            v = out.get("verdict") or {}
            print(f"      -> confirmed={c.confirmed} type={c.verdict_type} "
                  f"layer={v.get('layer', '-')} site={c.crash_site or '-'} "
                  f"attempts={c.attempts} blocked={out.get('blocked')}")
    else:
        print("  (no feasible candidates to exploit)")
    print(f"  Tokens: {ea.usage.total_tokens:,} (${ea.usage.estimated_cost_usd:.2f})")

    # --- Summary ---
    total_tokens = da.usage.total_tokens + va.usage.total_tokens + ea.usage.total_tokens
    total_cost = (
        da.usage.estimated_cost_usd
        + va.usage.estimated_cost_usd
        + ea.usage.estimated_cost_usd
    )

    print("\n" + "=" * 60)
    print("PIPELINE SUMMARY")
    print("=" * 60)
    print(f"Total candidates discovered: {len(all_candidates)}")
    print(f"Feasible after vetting:      {len(feasible)}")
    print(f"Total tokens:                {total_tokens:,}")
    print(f"Estimated cost:              ${total_cost:.2f}")

    return all_candidates


def run_single_pattern(
    source_dir: str,
    config: dict,
    pattern_id: str,
    model: str = "claude-opus-4-5-20251101",
) -> list[Candidate]:
    """Run the pipeline for a single pattern."""
    patterns = config["patterns"]
    entry_points = flatten_entry_points(config["entry_points"])

    pattern = None
    for p in patterns:
        if p["id"] == pattern_id:
            pattern = p
            break

    if pattern is None:
        print(f"Pattern '{pattern_id}' not found. Available:")
        for p in patterns:
            print(f"  - {p['id']}: {p['name']}")
        sys.exit(1)

    print(f"Running single pattern: {pattern['name']}")
    da = DiscoveryAgent(source_dir, model=model)
    candidates = da.run(pattern, entry_points)

    print(f"\nDiscovery found {len(candidates)} candidates")
    for c in candidates:
        print(f"  - {c.candidate_id}: {c.function_name} ({c.description[:80]})")

    return candidates


def main() -> None:
    parser = argparse.ArgumentParser(
        description="iFinder-style vulnerability discovery pipeline for FlexRIC"
    )
    parser.add_argument(
        "--source",
        required=True,
        help="Path to FlexRIC v2.0.0 source directory",
    )
    parser.add_argument(
        "--config",
        default=str(Path(__file__).parent / "config"),
        help="Path to configuration directory (default: agent_pipeline/config/)",
    )
    parser.add_argument(
        "--mode",
        choices=["full", "evaluate", "single", "discovery_only"],
        default="full",
        help="Pipeline mode",
    )
    parser.add_argument(
        "--pattern",
        help="Pattern ID for single-pattern mode",
    )
    parser.add_argument(
        "--model",
        default="claude-opus-4-5-20251101",
        help="Claude model to use (default: claude-opus-4-5-20251101; a full run on "
             "Opus costs ~$23). Lighter models may refuse the security-testing prompts.",
    )
    parser.add_argument(
        "--output",
        default="",
        help="Output directory for results",
    )

    args = parser.parse_args()

    # Validate source directory
    source = Path(args.source)
    if not source.exists():
        print(f"Error: Source directory not found: {args.source}")
        sys.exit(1)

    # Load configuration
    config = load_config(args.config)

    if args.mode == "evaluate":
        harness = EvaluationHarness(
            source_dir=args.source,
            config_dir=args.config,
            output_dir=args.output or args.config,
            model=args.model,
        )
        harness.run_all_configurations()

    elif args.mode == "full":
        candidates = run_full_pipeline(args.source, config, args.model)
        # Save results
        out_dir = Path(args.output) if args.output else Path(args.config)
        out_dir.mkdir(parents=True, exist_ok=True)
        results = [
            {
                "candidate_id": c.candidate_id,
                "pattern_id": c.pattern_id,
                "entry_point": c.entry_point,
                "function_name": c.function_name,
                "file_path": c.file_path,
                "description": c.description,
                "feasible": c.feasible,
                "verdict_type": c.verdict_type,
                "poc_description": c.poc_description or "",
                "confirmed": c.confirmed,
                "exact_path": c.exact_path,
                "crash_site": c.crash_site,
                "attempts": c.attempts,
                "log_evidence": c.log_evidence or "",
                "matched_cve": c.matched_cve,
                "stage_produced": c.stage_produced,
            }
            for c in candidates
        ]
        with open(out_dir / "results_full.json", "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
        # Honest ledger: a crash counts once per DISTINCT observed site; multiple
        # candidates sharing one PoC crash are NOT counted as separate confirmations.
        ledger = build_honest_ledger(candidates)
        with open(out_dir / "honest_ledger_full.json", "w", encoding="utf-8") as f:
            json.dump(ledger, f, indent=2)
        print(f"\nResults saved to {out_dir / 'results_full.json'}")
        print("HONEST LEDGER:", json.dumps(ledger["summary"], indent=2))

    elif args.mode == "single":
        if not args.pattern:
            print("Error: --pattern required for single mode")
            sys.exit(1)
        run_single_pattern(args.source, config, args.pattern, args.model)

    elif args.mode == "discovery_only":
        da = DiscoveryAgent(args.source, model=args.model)
        entry_points = flatten_entry_points(config["entry_points"])
        all_candidates: list[Candidate] = []
        for pattern in config["patterns"]:
            candidates = da.run(pattern, entry_points)
            all_candidates.extend(candidates)
        print(f"Discovery found {len(all_candidates)} total candidates")


if __name__ == "__main__":
    main()
