"""Falsification test for review #1: does spec.setup/trigger actually drive the C source?

This test compiles NOTHING against a live target, sends nothing, and runs no exploit.
It only calls ``_compile_spec_to_c`` (pure string generation) with two specs that differ
in their LLM-chosen parameters and asks a single question per engine:

    When the generated spec changes, does the emitted C source change?

An engine is **spec-sensitive** if different specs yield different source (the generated
scenario genuinely drives the attempt). It is **spec-inert** if the source is byte-identical
regardless of the spec (the engine ignores spec.setup/trigger and runs a fixed template —
so the refine loop cannot converge for it, because its input never changes).

It also checks the live-path ROUTING: MINO engines (missing_identity_validation /
missing_ownership_check) are intercepted by ``LiveScenarioRunner.run`` and sent to the
fixed dual-xApp harness BEFORE ``_run_poc`` — so their spec-compiler is dead code on the
live path, and this test asserts that interception (without touching a testbed).

Run:  python -m agent_pipeline.generation.tests.test_spec_compilation_falsification
"""

from __future__ import annotations

from ..scenario_spec import (
    Actor,
    PrimitiveCall,
    ScenarioSpec,
    ScenarioTarget,
)
from ..scenario_runner import _compile_spec_to_c


def _spec(engine: str, *, xapp_id: int, ric_req: int, ran_func: int,
          num_conn: int, revision: int = 0) -> ScenarioSpec:
    """A valid spec whose knobs cover every path _extract_attack_params reads."""
    return ScenarioSpec(
        candidate_id=f"FALSIFY-{engine}",
        pattern_id="",
        engine=engine,
        actors=[Actor(role="attacker", actor_id="attacker_xapp", lifetime="transient")],
        setup=[
            PrimitiveCall(kind="register_e2_node", actor_id="attacker_xapp",
                          params={"func_id": str(ran_func), "node_identity": "gNB-1"}),
            PrimitiveCall(kind="set_identifier", actor_id="attacker_xapp",
                          params={"xapp_id": str(xapp_id),
                                  "ric_request_id": str(ric_req)}),
        ],
        trigger=[
            PrimitiveCall(kind="send_e2_message", actor_id="attacker_xapp",
                          params={"message_type": "SUBSCRIPTION",
                                  "fields": {"xapp_id": str(xapp_id),
                                             "ric_requestor_id": str(ric_req),
                                             "ran_function_id": str(ran_func),
                                             "num_connections": str(num_conn)}}),
        ],
        target=ScenarioTarget(predicted_site="e2ap_msg_dec_asn.c:370"),
        revision=revision,
    )


def _source(engine: str, **knobs) -> str | None:
    out = _compile_spec_to_c(_spec(engine, **knobs))
    return out[0] if out else None


def _is_spec_sensitive(engine: str) -> tuple[bool, bool]:
    """Compile two DIFFERENT specs for ``engine``. Returns (compiled_ok, source_differs)."""
    a = _source(engine, xapp_id=1111, ric_req=1111, ran_func=100, num_conn=5)
    b = _source(engine, xapp_id=2222, ric_req=2222, ran_func=200, num_conn=50)
    if a is None or b is None:
        return (False, False)
    return (True, a != b)


ENGINES = [
    # engine                         in-29  reaches _run_poc?  expected
    ("duplicate_e2_node",            9,     True,   "inert"),      # PB2 — 8 of the 17 unconfirmed
    ("unchecked_reference",          9,     True,   "sensitive"),  # PB3 — 9 of the 17 unconfirmed (value-only)
    ("unbounded_allocation",         4,     True,   "sensitive"),  # PC1 — the genuine win
    ("residual_state",               2,     True,   "inert"),      # PD3
    ("absent_field",                 0,     True,   "inert"),      # PA2 (not in the 29)
    ("missing_identity_validation",  4,     False,  "sensitive"),  # PD1 — compiler is DEAD on live path
    ("missing_ownership_check",      1,     False,  "sensitive"),  # PD2 — compiler is DEAD on live path
]


def _routing_reaches_run_poc(engine: str) -> bool:
    """True if LiveScenarioRunner.run() dispatches this engine to _run_poc (not _run_mino).

    Stubs both handlers so nothing touches a testbed.
    """
    from ..scenario_runner import LiveScenarioRunner

    runner = LiveScenarioRunner()
    hit = {"poc": False, "mino": False}
    runner._run_poc = lambda spec: hit.__setitem__("poc", True)   # type: ignore[assignment]
    runner._run_mino = lambda spec: hit.__setitem__("mino", True)  # type: ignore[assignment]
    runner.run(_spec(engine, xapp_id=1, ric_req=1, ran_func=1, num_conn=1))
    return hit["poc"] and not hit["mino"]


def main() -> None:
    print("=" * 90)
    print("REVIEW #1 FALSIFICATION — does the generated spec drive the emitted C source?")
    print("=" * 90)
    print(f"{'engine':<30}{'in29':>5}{'live->_run_poc':>16}"
          f"{'spec-sensitive':>16}{'verdict':>12}")
    print("-" * 90)

    rows = []
    for engine, n29, _exp_poc, expected in ENGINES:
        compiled_ok, differs = _is_spec_sensitive(engine)
        reaches_poc = _routing_reaches_run_poc(engine)
        # On the LIVE path an engine only matters if it reaches _run_poc.
        # MINO engines are intercepted -> their compiler never runs live (dead code).
        live_sensitive = differs and reaches_poc
        actual = "sensitive" if differs else ("INERT" if compiled_ok else "NO-COMPILE")
        verdict = "ok" if actual.lower() == expected else "CHANGED"
        rows.append((engine, n29, reaches_poc, differs, live_sensitive, actual, verdict))
        print(f"{engine:<30}{n29:>5}{str(reaches_poc):>16}"
              f"{str(differs):>16}{actual:>12}")

    print("-" * 90)

    # --- Honest, research-relevant assertions (the claims the presentation rests on) ---

    sens = {e: (differs and poc) for e, _, poc, differs, _, _, _ in rows}
    inert_live = [e for e, _, poc, differs, _, _, _ in rows if poc and not differs]
    dead_compiler = [e for e, _, poc, differs, _, _, _ in rows if differs and not poc]

    # 1. The one genuine win: unbounded_allocation varies with the spec AND runs live.
    assert sens["unbounded_allocation"], \
        "unbounded_allocation should be spec-sensitive on the live path (num_connections)"

    # 2. The 8 PB2 unconfirmed won't move: duplicate_e2_node is spec-INERT (identical bytes).
    assert not rows[0][3], \
        "duplicate_e2_node should be spec-INERT (params ignored) — proves PB2's 8 won't move"

    # 3. residual_state is spec-INERT too.
    assert not sens["residual_state"], "residual_state should be spec-inert"

    # 4. MINO compilers are DEAD on the live path (routing interception).
    assert not _routing_reaches_run_poc("missing_identity_validation"), \
        "MINO engine must route to _run_mino, not _run_poc"
    assert not _routing_reaches_run_poc("missing_ownership_check"), \
        "MOC engine must route to _run_mino, not _run_poc"

    print("HONEST CLASSIFICATION (live path):")
    print(f"  genuinely spec-driven live : "
          f"{[e for e in sens if sens[e]]}")
    print(f"  spec-INERT (fixed template): {inert_live}")
    print(f"  compiler DEAD on live path : {dead_compiler}  "
          f"(routed to the fixed MINO harness instead)")
    print()
    print("  => Of the 17 unconfirmed crash candidates:")
    print("       8x duplicate_e2_node  -> spec-INERT  -> identical code -> still unconfirmed")
    print("       9x unchecked_reference-> value-only  -> same crash site -> very likely still unconfirmed")
    print("  => #1 genuinely helps only unbounded_allocation (num_connections).")
    print("=" * 90)
    print("OK: falsification assertions passed (they encode the CURRENT honest state;")
    print("    a failure here means an engine's spec-sensitivity changed — re-examine).")


if __name__ == "__main__":
    main()
