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
from .agents.exploitation import ExploitationAgent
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


def run_full_pipeline(
    source_dir: str,
    config: dict,
    model: str = "claude-sonnet-5-5",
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

    # --- Stage 3: Exploitation ---
    print("\n" + "=" * 60)
    print("STAGE 3: EXPLOITATION AGENT")
    print("=" * 60)
    ea = ExploitationAgent(
        source_dir,
        testbed_config=testbed_cfg,
        model="claude-opus-4-8",
    )
    all_candidates = ea.run(all_candidates)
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
    model: str = "claude-sonnet-5-5",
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
        default="claude-sonnet-5-5",
        help="Claude model to use",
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
                "log_evidence": c.log_evidence or "",
                "matched_cve": c.matched_cve,
                "stage_produced": c.stage_produced,
            }
            for c in candidates
        ]
        with open(out_dir / "results_full.json", "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
        print(f"\nResults saved to {out_dir / 'results_full.json'}")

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
