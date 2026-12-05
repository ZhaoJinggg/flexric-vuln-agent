"""Test the no-API generator seam: ScenarioSpec round-trip + FileScenarioGenerator.

This exercises design B's subscription/Claude-Code path (``--generator file``): a subagent
authors a ScenarioSpec as JSON, and ``FileScenarioGenerator`` replays it into the loop with
NO model call. Touches no testbed, compiles nothing, sends nothing.

Run:  python -m agent_pipeline.generation.tests.test_file_generator
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from ..scenario_spec import Actor, PrimitiveCall, ScenarioSpec, ScenarioTarget
from ..scenario_generator import FileScenarioGenerator, SpecNotFoundError


class _Cand:
    """Minimal stand-in for agents.base.Candidate (avoids the anthropic import)."""

    def __init__(self, cid: str, pattern: str) -> None:
        self.candidate_id = cid
        self.pattern_id = pattern


def _full_spec() -> ScenarioSpec:
    return ScenarioSpec(
        candidate_id="PC1-SIM-001", pattern_id="PC1", engine="unbounded_allocation",
        actors=[Actor(role="attacker", actor_id="a", lifetime="transient")],
        setup=[PrimitiveCall(kind="register_e2_node", actor_id="a",
                             params={"func_id": "148"})],
        trigger=[PrimitiveCall(kind="send_e2_message", actor_id="a",
                               params={"message_type": "SUBSCRIPTION",
                                       "fields": {"num_connections": "50"}})],
        target=ScenarioTarget(class_predicate="allocation_count_exceeds_cap"),
    )


def main() -> None:
    # 1. round-trip is lossless
    s = _full_spec()
    assert ScenarioSpec.from_dict(s.to_dict()).to_dict() == s.to_dict(), \
        "ScenarioSpec round-trip must be lossless"

    # 2. a terse hand-authored spec (engine + one trigger) still loads
    terse = {"candidate_id": "X-1", "engine": "residual_state",
             "trigger": [{"kind": "send_e2_message",
                          "params": {"c_full_source": "int main(void){return 0;}"}}]}
    t = ScenarioSpec.from_dict(terse)
    assert t.engine == "residual_state"
    assert t.trigger[0].params["c_full_source"].startswith("int main")

    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "PC1-SIM-001.json").write_text(json.dumps(s.to_dict()))
        gen = FileScenarioGenerator(specs_dir=d)

        # 3. propose loads the authored spec and marks the no-API provenance
        got = gen.propose(_Cand("PC1-SIM-001", "PC1"))
        assert got.engine == "unbounded_allocation"
        assert any("no-API" in h for h in got.history), "must record no-API provenance"

        # 4. generator proposes a spec, never a verdict (design §2)
        assert not hasattr(got, "confirmed")

        # 5. missing spec is an honest error, not a silent placeholder
        try:
            gen.propose(_Cand("NOPE-999", "PC1"))
            raise AssertionError("expected SpecNotFoundError for a missing spec")
        except SpecNotFoundError:
            pass

        # 6. refine with no authored revision bumps revision and stays honest
        refined = gen.refine(got, observed=type("O", (), {"reached_site": ""})())
        assert refined.revision == got.revision + 1
        assert any("no further authored revision" in h for h in refined.history)

    print("OK: ScenarioSpec round-trip + FileScenarioGenerator seam (no-API) verified.")


if __name__ == "__main__":
    main()
