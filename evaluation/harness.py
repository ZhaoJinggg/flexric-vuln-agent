"""Evaluation harness for running the pipeline in different configurations.

Configurations (matching iFinder's ablation study):
1. Full pipeline: Discovery + Vetting + Exploitation
2. Minus Vetting: Discovery + Exploitation (no cross-checking)
3. Minus Exploitation: Discovery + Vetting (no PoC generation)
4. Prompt-only: Single LLM call with patterns, no agent structure

Metrics per run:
- TP: candidates matching a ground-truth CVE, confirmed
- FP: candidates not matching any ground-truth CVE
- FN: ground-truth CVEs not found
- Cost: total tokens consumed, estimated USD
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..agents.base import Candidate, TokenUsage
from ..agents.discovery import DiscoveryAgent
from ..agents.vetting import VettingAgent
from ..agents.exploitation import ExploitationAgent


@dataclass
class RunMetrics:
    """Metrics for a single pipeline run."""

    configuration: str
    tp: int = 0
    fp: int = 0
    fn: int = 0
    new_findings: int = 0
    total_candidates: int = 0
    feasible_candidates: int = 0
    confirmed_candidates: int = 0
    wall_clock_seconds: float = 0.0
    token_usage: TokenUsage = field(default_factory=TokenUsage)
    matched_cves: list[str] = field(default_factory=list)
    missed_cves: list[str] = field(default_factory=list)

    @property
    def precision(self) -> float:
        denom = self.tp + self.new_findings + self.fp
        if denom == 0:
            return 0.0
        return (self.tp + self.new_findings) / denom

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        if denom == 0:
            return 0.0
        return self.tp / denom

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        if p + r == 0:
            return 0.0
        return 2 * p * r / (p + r)

    def to_dict(self) -> dict[str, Any]:
        return {
            "configuration": self.configuration,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "new_findings": self.new_findings,
            "precision": f"{self.precision:.1%}",
            "recall": f"{self.recall:.1%}",
            "f1": f"{self.f1:.1%}",
            "total_candidates": self.total_candidates,
            "feasible_candidates": self.feasible_candidates,
            "confirmed_candidates": self.confirmed_candidates,
            "wall_clock_seconds": round(self.wall_clock_seconds, 1),
            "total_tokens": self.token_usage.total_tokens,
            "estimated_cost_usd": round(self.token_usage.estimated_cost_usd, 2),
            "matched_cves": self.matched_cves,
            "missed_cves": self.missed_cves,
        }


def _load_ground_truth(config_dir: str) -> list[dict[str, Any]]:
    """Load ground-truth CVEs from config."""
    gt_path = Path(config_dir) / "ground_truth.yaml"
    with open(gt_path, encoding="utf-8") as f:
        data = yaml.safe_load(f)
    return data.get("cves", [])


def _match_candidate_to_cve(
    candidate: Candidate, ground_truth: list[dict[str, Any]]
) -> str | None:
    """Try to match a candidate to a ground-truth CVE.

    Matching heuristic: same pattern_id AND overlapping entry_point or
    function_name. This is conservative; manual review is the final arbiter.
    """
    from ..testbed.poc_builder import engine_key
    cand_engine = engine_key(candidate.pattern_id)
    for cve in ground_truth:
        # Check pattern match (via engine key so v2 ids line up with ground_truth)
        if cand_engine == engine_key(cve.get("pattern", "")):
            # Check entry-point overlap
            cve_entry = cve.get("entry_point", "")
            if (
                cve_entry
                and (
                    cve_entry in candidate.entry_point
                    or candidate.entry_point in cve_entry
                )
            ):
                return cve["id"]
            # Check function overlap
            if cve_entry and cve_entry in candidate.function_name:
                return cve["id"]
    return None


class EvaluationHarness:
    """Runs the pipeline in different configurations and collects metrics."""

    def __init__(
        self,
        source_dir: str,
        config_dir: str,
        output_dir: str = "",
        model: str = "claude-sonnet-4-20250514",
    ):
        self.source_dir = source_dir
        self.config_dir = config_dir
        self.output_dir = output_dir or config_dir
        self.model = model
        self.ground_truth = _load_ground_truth(config_dir)

        # Load patterns and entry points
        with open(Path(config_dir) / "patterns.yaml", encoding="utf-8") as f:
            self.patterns = yaml.safe_load(f).get("patterns", [])
        with open(Path(config_dir) / "entry_points.yaml", encoding="utf-8") as f:
            ep_data = yaml.safe_load(f).get("entry_points", {})
            self.entry_points = []
            for group in ep_data.values():
                self.entry_points.extend(group)

    def run_full(self) -> RunMetrics:
        """Full pipeline: Discovery + Vetting + Exploitation."""
        start = time.time()
        metrics = RunMetrics(configuration="full")

        # Discovery
        da = DiscoveryAgent(self.source_dir, model=self.model)
        all_candidates: list[Candidate] = []
        for pattern in self.patterns:
            candidates = da.run(pattern, self.entry_points)
            all_candidates.extend(candidates)
        metrics.total_candidates = len(all_candidates)
        metrics.token_usage = da.usage

        # Vetting
        va = VettingAgent(self.source_dir, model=self.model)
        all_candidates = va.run(all_candidates)
        feasible = [c for c in all_candidates if c.feasible]
        metrics.feasible_candidates = len(feasible)
        metrics.token_usage.input_tokens += va.usage.input_tokens
        metrics.token_usage.output_tokens += va.usage.output_tokens
        metrics.token_usage.calls += va.usage.calls

        # Exploitation
        ea = ExploitationAgent(self.source_dir, model=self.model)
        all_candidates = ea.run(all_candidates)
        metrics.token_usage.input_tokens += ea.usage.input_tokens
        metrics.token_usage.output_tokens += ea.usage.output_tokens
        metrics.token_usage.calls += ea.usage.calls

        metrics.wall_clock_seconds = time.time() - start
        self._compute_metrics(all_candidates, metrics)
        self._save_results(metrics, all_candidates)
        return metrics

    def run_minus_vetting(self) -> RunMetrics:
        """Discovery + Exploitation, no vetting."""
        start = time.time()
        metrics = RunMetrics(configuration="full_minus_vetting")

        da = DiscoveryAgent(self.source_dir, model=self.model)
        all_candidates: list[Candidate] = []
        for pattern in self.patterns:
            candidates = da.run(pattern, self.entry_points)
            all_candidates.extend(candidates)
        metrics.total_candidates = len(all_candidates)
        metrics.token_usage = da.usage

        # Skip vetting -- mark all as feasible
        for c in all_candidates:
            c.feasible = True
        metrics.feasible_candidates = len(all_candidates)

        ea = ExploitationAgent(self.source_dir, model=self.model)
        all_candidates = ea.run(all_candidates)
        metrics.token_usage.input_tokens += ea.usage.input_tokens
        metrics.token_usage.output_tokens += ea.usage.output_tokens
        metrics.token_usage.calls += ea.usage.calls

        metrics.wall_clock_seconds = time.time() - start
        self._compute_metrics(all_candidates, metrics)
        self._save_results(metrics, all_candidates)
        return metrics

    def run_minus_exploitation(self) -> RunMetrics:
        """Discovery + Vetting, no exploitation."""
        start = time.time()
        metrics = RunMetrics(configuration="full_minus_exploitation")

        da = DiscoveryAgent(self.source_dir, model=self.model)
        all_candidates: list[Candidate] = []
        for pattern in self.patterns:
            candidates = da.run(pattern, self.entry_points)
            all_candidates.extend(candidates)
        metrics.total_candidates = len(all_candidates)
        metrics.token_usage = da.usage

        va = VettingAgent(self.source_dir, model=self.model)
        all_candidates = va.run(all_candidates)
        feasible = [c for c in all_candidates if c.feasible]
        metrics.feasible_candidates = len(feasible)
        metrics.token_usage.input_tokens += va.usage.input_tokens
        metrics.token_usage.output_tokens += va.usage.output_tokens
        metrics.token_usage.calls += va.usage.calls

        metrics.wall_clock_seconds = time.time() - start
        self._compute_metrics(all_candidates, metrics)
        self._save_results(metrics, all_candidates)
        return metrics

    def run_prompt_only(self) -> RunMetrics:
        """Single LLM call with patterns, no agent structure."""
        import anthropic as anth

        start = time.time()
        metrics = RunMetrics(configuration="prompt_only")

        pattern_text = "\n".join(
            f"- {p['name']}: {p['description']}" for p in self.patterns
        )
        entry_text = "\n".join(
            f"- {ep['function']} ({ep['protocol']})" for ep in self.entry_points
        )

        prompt = f"""\
You are analyzing FlexRIC v2.0.0 source code for implicit-trust vulnerabilities \
in the E2AP/E42 subscription flow.

Detection patterns:
{pattern_text}

Entry points:
{entry_text}

Source directory: {self.source_dir}

List all vulnerabilities you can identify, as a JSON array with fields:
candidate_id, pattern_id, entry_point, function_name, description, severity, attacker.

Be thorough but precise.
"""

        client = anth.Anthropic()
        response = client.messages.create(
            model=self.model,
            max_tokens=8192,
            temperature=0.1,
            messages=[{"role": "user", "content": prompt}],
        )

        metrics.token_usage.input_tokens = response.usage.input_tokens
        metrics.token_usage.output_tokens = response.usage.output_tokens
        metrics.token_usage.calls = 1

        # Parse response
        response_text = response.content[0].text if response.content else ""
        all_candidates = self._parse_prompt_only_response(response_text)
        metrics.total_candidates = len(all_candidates)
        metrics.feasible_candidates = len(all_candidates)

        metrics.wall_clock_seconds = time.time() - start
        self._compute_metrics(all_candidates, metrics)
        self._save_results(metrics, all_candidates)
        return metrics

    def run_all_configurations(self) -> list[RunMetrics]:
        """Run all four configurations and return comparative metrics."""
        results = []

        print("=" * 60)
        print("Running evaluation: prompt-only")
        print("=" * 60)
        results.append(self.run_prompt_only())

        print("=" * 60)
        print("Running evaluation: full minus exploitation")
        print("=" * 60)
        results.append(self.run_minus_exploitation())

        print("=" * 60)
        print("Running evaluation: full minus vetting")
        print("=" * 60)
        results.append(self.run_minus_vetting())

        print("=" * 60)
        print("Running evaluation: full pipeline")
        print("=" * 60)
        results.append(self.run_full())

        # Print comparison table
        self._print_comparison(results)
        return results

    def _compute_metrics(
        self, candidates: list[Candidate], metrics: RunMetrics
    ) -> None:
        """Compute TP/FP/FN against ground truth."""
        matched_cves: set[str] = set()

        for c in candidates:
            # Count only candidates the pipeline actually PASSED to exploitation.
            # Exclude both rejected (feasible is False) and unresolved (None) so a
            # fail-closed/unresolved verdict never inflates TP/FP.
            if not c.feasible:
                continue
            cve_match = _match_candidate_to_cve(c, self.ground_truth)
            if cve_match:
                c.matched_cve = cve_match
                matched_cves.add(cve_match)
                metrics.tp += 1
            else:
                metrics.fp += 1

        all_cve_ids = {cve["id"] for cve in self.ground_truth}
        missed = all_cve_ids - matched_cves
        metrics.fn = len(missed)
        metrics.matched_cves = sorted(matched_cves)
        metrics.missed_cves = sorted(missed)

    def _save_results(
        self, metrics: RunMetrics, candidates: list[Candidate]
    ) -> None:
        """Save results to JSON file."""
        out_dir = Path(self.output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        result = metrics.to_dict()
        result["candidates"] = [
            {
                "candidate_id": c.candidate_id,
                "pattern_id": c.pattern_id,
                "entry_point": c.entry_point,
                "function_name": c.function_name,
                "description": c.description[:500],
                "feasible": c.feasible,
                "matched_cve": c.matched_cve,
                "verdict_type": c.verdict_type,
            }
            for c in candidates
        ]

        fname = f"results_{metrics.configuration}.json"
        with open(out_dir / fname, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)
        print(f"Results saved to {out_dir / fname}")

    def _parse_prompt_only_response(
        self, response_text: str
    ) -> list[Candidate]:
        """Parse prompt-only response into candidates."""
        import re
        import uuid

        candidates = []
        json_match = re.search(r"\[[\s\S]*\]", response_text)
        if json_match:
            try:
                raw_list = json.loads(json_match.group())
                for item in raw_list:
                    c = Candidate(
                        candidate_id=item.get("candidate_id", str(uuid.uuid4())[:8]),
                        pattern_id=item.get("pattern_id", ""),
                        entry_point=item.get("entry_point", ""),
                        file_path="",
                        function_name=item.get("function_name", ""),
                        description=item.get("description", ""),
                        attacker=item.get("attacker", ""),
                        feasible=True,  # No vetting in prompt-only
                        stage_produced="prompt_only",
                    )
                    candidates.append(c)
            except json.JSONDecodeError:
                pass
        return candidates

    def _print_comparison(self, results: list[RunMetrics]) -> None:
        """Print a formatted comparison table."""
        print("\n" + "=" * 80)
        print("ABLATION STUDY RESULTS")
        print("=" * 80)
        header = f"{'Configuration':<30} {'TP':>4} {'FP':>4} {'FN':>4} {'Prec':>8} {'Rec':>8} {'F1':>8} {'Cost':>8}"
        print(header)
        print("-" * 80)
        for m in results:
            line = (
                f"{m.configuration:<30} "
                f"{m.tp:>4} {m.fp:>4} {m.fn:>4} "
                f"{m.precision:>7.1%} {m.recall:>7.1%} {m.f1:>7.1%} "
                f"${m.token_usage.estimated_cost_usd:>6.2f}"
            )
            print(line)
        print("=" * 80)
