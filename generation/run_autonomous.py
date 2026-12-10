"""Component B autonomous runner — the full generate + live-run + confirm path.

Runs the refine loop (design B §6) with the REAL generator, runner and dispatcher on
a list of candidates. Each candidate gets an autonomous attempt: the LLM proposes a
scenario, the testbed executes it, the reach predicate checks, and if reached the
dispatcher renders the authoritative verdict. No human-written harness in the loop.

Usage:
    python -m agent_pipeline.generation.run_autonomous [--budget 5] [--model claude-opus-4-5-20251101] [--out results/autonomous_run.json]
    python -m agent_pipeline.generation.run_autonomous --candidate-ids MIV-002,DA-001 --budget 3
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parent.parent.parent / ".env")


def _candidate_from_dict(c: dict):
    from ..agents.base import Candidate

    return Candidate(
        candidate_id=c.get("candidate_id", ""),
        pattern_id=c.get("pattern_id", ""),
        entry_point=c.get("entry_point", ""),
        file_path=c.get("file_path", ""),
        function_name=c.get("function_name", ""),
        line_number=c.get("line_number"),
        description=c.get("description", ""),
    )


def _load_sim_candidates(candidate_ids: list[str] | None = None) -> list:
    """Load the CURRENT clean-room candidate set from ``discovery_sim_*.json`` (all 9
    patterns). This is the set the clean-room EA actually ran against; the API path
    (``--candidates sim``) targets it so external reproduction hits the real candidates,
    not the stale ``aligned_full29`` set."""
    import glob

    results_dir = Path(__file__).resolve().parent.parent / "results"
    candidates = []
    for path in sorted(glob.glob(str(results_dir / "discovery_sim_*.json"))):
        try:
            with open(path, encoding="utf-8") as f:
                rows = json.load(f)
        except Exception as exc:  # noqa: BLE001
            print(f"[autonomous] WARN: could not read {path}: {exc}", file=sys.stderr)
            continue
        for c in rows if isinstance(rows, list) else []:
            cid = c.get("candidate_id", "")
            if candidate_ids and cid not in candidate_ids:
                continue
            try:
                candidates.append(_candidate_from_dict(c))
            except Exception as exc:  # noqa: BLE001
                print(f"[autonomous] WARN: skipped sim candidate {cid}: "
                      f"{type(exc).__name__}: {exc}", file=sys.stderr)
    return candidates


def _load_candidates(candidate_ids: list[str] | None = None,
                     source: str = "aligned") -> list:
    """Load candidates. ``source='sim'`` uses the current clean-room ``discovery_sim_*``
    set; ``source='aligned'`` (default) uses the historical discovery_v2 + aligned_full29
    set for backward compatibility."""
    if source == "sim":
        return _load_sim_candidates(candidate_ids)

    results_dir = Path(__file__).resolve().parent.parent / "results"

    discovery_path = results_dir / "discovery" / "discovery_v2.json"
    aligned_path = results_dir / "aligned_full29.json"

    if not discovery_path.exists():
        print("[ERROR] discovery_v2.json not found; try --candidates sim", file=sys.stderr)
        return []

    with open(discovery_path, encoding="utf-8") as f:
        discovery_raw = json.load(f)

    aligned_meta: dict[str, dict] = {}
    if aligned_path.exists():
        with open(aligned_path, encoding="utf-8") as f:
            for entry in json.load(f):
                aligned_meta[entry["id"]] = entry

    candidates = []
    for c in discovery_raw:
        cid = c.get("candidate_id", "")
        if candidate_ids and cid not in candidate_ids:
            continue
        if not candidate_ids and cid not in aligned_meta:
            continue
        try:
            cand = _candidate_from_dict(c)
            meta = aligned_meta.get(cid, {})
            cand._aligned_route = meta.get("route", "")
            cand._aligned_site = meta.get("site", "")
            cand._aligned_confirmed = meta.get("confirmed", False)
            candidates.append(cand)
        except Exception as exc:
            print(f"[autonomous] WARN: skipped candidate {cid}: "
                  f"{type(exc).__name__}: {exc}", file=sys.stderr)
            continue
    return candidates


def run(
    candidate_ids: list[str] | None = None,
    budget: int = 5,
    model: str = "claude-opus-4-5-20251101",
    out_path: str | None = None,
    mino_victim_dur: int = 20,
    generator_kind: str = "llm",
    specs_dir: str | None = None,
    source: str = "aligned",
) -> dict[str, Any]:
    """Run the autonomous path on selected (or all) candidates.

    ``generator_kind`` selects the B §6 generator:
      * ``llm``  — ``LLMScenarioGenerator`` (Anthropic API; the external-reproduction path).
      * ``file`` — ``FileScenarioGenerator`` (no-API; replays subagent-authored specs from
                   ``specs_dir`` — the Claude Code / subscription path).
      * ``mock`` — ``MockScenarioGenerator`` (inert placeholder; wiring smoke only).
    Both real generators feed the identical LiveScenarioRunner -> RefineLoop ->
    ConfirmationDispatcher path, so both are B-conformant; only the generator differs.
    """
    from .scenario_runner import LiveScenarioRunner
    from .refine_loop import CompositeReachPredicate, RefineLoop, RefineResult
    from ..confirmation.dispatcher import ConfirmationDispatcher

    candidates = _load_candidates(candidate_ids, source=source)
    if not candidates:
        print("[autonomous] No candidates to run.")
        return {"candidates": [], "summary": {}}

    if generator_kind == "file":
        from .scenario_generator import FileScenarioGenerator

        if not specs_dir:
            specs_dir = str(Path(__file__).resolve().parent / "specs")
        generator = FileScenarioGenerator(specs_dir=specs_dir)
        print(f"[autonomous] generator=file (no-API), specs_dir={specs_dir}")
    elif generator_kind == "mock":
        from .scenario_generator import MockScenarioGenerator

        generator = MockScenarioGenerator()
        print("[autonomous] generator=mock (inert placeholder — wiring smoke only)")
    else:
        from .scenario_generator import LLMScenarioGenerator

        generator = LLMScenarioGenerator(model=model)
        print(f"[autonomous] generator=llm (API), model={model}")
    runner = LiveScenarioRunner(mino_victim_dur=mino_victim_dur)
    predicate = CompositeReachPredicate()
    dispatcher = ConfirmationDispatcher(model=model)

    events: list[str] = []

    def on_event(msg: str):
        events.append(msg)
        print(f"[autonomous] {msg}")

    loop = RefineLoop(
        generator=generator,
        runner=runner,
        predicate=predicate,
        authority=dispatcher,
        budget=budget,
        on_event=on_event,
    )

    results: list[dict[str, Any]] = []
    for cand in candidates:
        print(f"\n{'=' * 60}")
        print(f"[autonomous] candidate={cand.candidate_id} pattern={cand.pattern_id}")
        print(f"{'=' * 60}")
        t0 = time.time()
        try:
            r: RefineResult = loop.run(cand)
            elapsed = time.time() - t0
            entry = {
                "candidate_id": cand.candidate_id,
                "pattern_id": cand.pattern_id,
                "reached": r.reached,
                "status": r.status,
                "attempts": r.attempts,
                "elapsed_s": round(elapsed, 1),
                "verdict": {
                    "confirmed": getattr(r.verdict, "confirmed", None),
                    "oracle": getattr(r.verdict, "oracle", ""),
                    "signal_type": getattr(r.verdict, "signal_type", ""),
                    "evidence": getattr(r.verdict, "evidence", ""),
                    "crash_site": getattr(r.verdict, "crash_site", ""),
                    "site_matched": getattr(r.verdict, "site_matched", None),
                }
                if r.verdict
                else None,
                "final_spec": r.final_spec.to_dict(),
                "observed_history": [o.summary() for o in r.observed_history],
            }
        except Exception as exc:
            elapsed = time.time() - t0
            entry = {
                "candidate_id": cand.candidate_id,
                "pattern_id": cand.pattern_id,
                "reached": False,
                "status": f"error: {exc}",
                "attempts": 0,
                "elapsed_s": round(elapsed, 1),
                "verdict": None,
                "final_spec": None,
                "observed_history": [],
            }
            print(f"[autonomous] ERROR on {cand.candidate_id}: {exc}")
        results.append(entry)
        runner._attempt = 0

    total = len(results)
    reached = sum(1 for r in results if r["reached"])
    confirmed = sum(
        1 for r in results if r.get("verdict") and r["verdict"].get("confirmed")
    )
    summary = {
        "total": total,
        "reached": reached,
        "confirmed": confirmed,
        "reach_rate": f"{reached}/{total}",
        "confirm_rate": f"{confirmed}/{total}",
        "model": model,
        "budget": budget,
    }

    output = {"summary": summary, "results": results, "events": events}

    out = (
        Path(out_path)
        if out_path
        else Path(__file__).resolve().parent.parent / "results" / "autonomous_run.json"
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2, default=str)
    print(f"\n[autonomous] Results written to {out}")
    print(f"[autonomous] SUMMARY: {summary}")
    return output


def main():
    parser = argparse.ArgumentParser(
        description="Component B autonomous scenario generation + live run"
    )
    parser.add_argument(
        "--candidate-ids",
        type=str,
        default=None,
        help="Comma-separated candidate IDs to run (default: all)",
    )
    parser.add_argument(
        "--budget", type=int, default=None,
        help="Refine attempts per candidate (default: 1 for --generator file, else 5)"
    )
    parser.add_argument(
        "--model",
        type=str,
        default="claude-opus-4-5-20251101",
        help="Model for LLM scenario generation",
    )
    parser.add_argument(
        "--generator", type=str, default="llm", choices=["llm", "file", "mock"],
        help="Scenario generator: llm=Anthropic API (reproduction), "
             "file=no-API replay of subagent-authored specs (Claude Code), mock=inert",
    )
    parser.add_argument(
        "--specs-dir", type=str, default=None,
        help="Directory of authored ScenarioSpec JSONs for --generator file "
             "(default: generation/specs)",
    )
    parser.add_argument(
        "--candidates", type=str, default="aligned", choices=["aligned", "sim"],
        help="Candidate source: sim=current clean-room discovery_sim_* set, "
             "aligned=historical aligned_full29 set",
    )
    parser.add_argument("--out", type=str, default=None, help="Output JSON path")
    parser.add_argument(
        "--mino-victim-dur",
        type=int,
        default=20,
        help="MINO victim xApp duration (seconds)",
    )
    args = parser.parse_args()

    ids = (
        [x.strip() for x in args.candidate_ids.split(",")]
        if args.candidate_ids
        else None
    )
    budget = args.budget if args.budget is not None else (
        1 if args.generator == "file" else 5)
    run(
        candidate_ids=ids,
        budget=budget,
        model=args.model,
        out_path=args.out,
        mino_victim_dur=args.mino_victim_dur,
        generator_kind=args.generator,
        specs_dir=args.specs_dir,
        source=args.candidates,
    )


if __name__ == "__main__":
    main()
