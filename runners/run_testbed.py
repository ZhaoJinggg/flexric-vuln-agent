"""Batch testbed execution: run PoC templates against FlexRIC and update results.

LEGACY driver, superseded by ``run_testbed_refine.py`` (per-candidate refine loop +
strict LogJudge oracle). Kept for the class-template smoke runs. It now confirms a
candidate ONLY on an exact-path (DIRECT_MATCH) crash: a template that crashes at
another site of the same pattern class is recorded as class-only / NOT confirmed, and
non-crash signals are never confirmed here. Crash evidence is scanned from the RIC's
own log only, never the PoC's stdout.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

# Add repo root to path for imports
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from agent_pipeline.testbed.runner import TestbedRunner, TestbedResult
from agent_pipeline.testbed.poc_builder import (
    build_absent_ie_poc,
    build_duplicate_e2_setup_poc,
    build_forged_sub_response_poc,
    build_e42_xapp_poc,
    build_unbounded_alloc_poc,
    build_residual_state_poc,
)
from agent_pipeline.confirmation.crash_detector import CrashDetector

RESULTS_FILE = Path(__file__).resolve().parent.parent / "results" / "results_full.json"


def run_poc_template(
    runner: TestbedRunner,
    name: str,
    c_source: str,
    needs_agent: bool,
    needs_asn: bool,
) -> TestbedResult:
    """Compile and run a single PoC template."""
    print(f"\n{'='*60}")
    print(f"Running PoC: {name}")
    print(f"  needs_agent={needs_agent}, needs_asn={needs_asn}")
    print(f"{'='*60}")

    result = runner.execute_poc_full(
        c_source, poc_name=name,
        need_agent=needs_agent, needs_asn=needs_asn,
    )

    print(f"  compiled: {result.poc_compiled}")
    if result.poc_compile_error:
        print(f"  compile error: {result.poc_compile_error[:200]}")
    print(f"  executed: {result.executed}")
    print(f"  poc_exit_code: {result.poc_exit_code}")
    print(f"  ric_exit_code: {result.ric_exit_code}")
    if result.ric_stdout:
        print(f"  ric_log (last 5 lines):")
        for line in result.ric_stdout.splitlines()[-5:]:
            print(f"    {line}")

    return result


def analyze_result(
    detector: CrashDetector, result: TestbedResult, state_change_poc: bool = False,
) -> tuple[bool, str, str]:
    """Analyze a testbed result for crash/state-change evidence.

    Returns: (confirmed, verdict_type, log_evidence)
    """
    if not result.executed:
        return False, "not_confirmed", result.error or "PoC did not execute"

    ric_exit = result.ric_exit_code
    # Scan the RIC's OWN log only. The PoC's stdout is never crash evidence.
    crash = detector.check(ric_exit, result.ric_stdout or "")

    if crash.crashed:
        evidence_parts = [crash.summary]
        if crash.evidence_lines:
            evidence_parts.extend(crash.evidence_lines[:5])
        return True, "crash", "\n".join(evidence_parts)

    # NOTE: non-crash (state-change) confirmation is NOT decided here. A PoC printing
    # its own status string is never evidence. Non-crash verdicts go through the strict
    # LogJudge oracle in the per-candidate loop (run_testbed_refine.py); this legacy
    # class-template driver reports crash-or-not only.
    _ = state_change_poc  # retained for signature compatibility; intentionally unused

    # RIC survived -- check if it was alive
    if ric_exit == 0 or ric_exit is None:
        return False, "not_confirmed", "RIC remained alive after PoC execution"

    return False, "not_confirmed", f"RIC exit code {ric_exit}, no crash pattern matched"


# Candidate -> PoC template assignment
# Each candidate is mapped to the PoC that exercises its specific code path.
POC_ASSIGNMENT = {
    # absent_field pattern -> absent_ie PoC (exact match)
    "cfcc2d3f": "absent_ie",

    # unchecked_reference -> forged_sub_response
    "15f65185": "forged_sub_response",

    # missing_identity_validation -> E42 xApp path or duplicate E2 setup
    "MIV-001": "e42_xapp",           # E42 subscription handler - no sender xapp_id check
    "MIV-002": "e42_xapp",           # E42 control handler - no sender xapp_id check
    "MIV-003": "e42_xapp",           # E42 subscription delete - no sender check
    "MIV-004": "e42_xapp",           # iApp indication forwarding - no sender check
    "MIV-005": "duplicate_e2_setup",  # E2 path - duplicate node ID (exact match)
    "MIV-006": "e42_xapp",           # E42 setup - no authentication

    # missing_ownership_check -> E42 xApp path (forged xapp_id)
    "MOC-001": "e42_xapp",           # E42 subscription - can use any xapp_id
    "MOC-002": "e42_xapp",           # iApp map lookup - forged ID triggers assert
    "MOC-003": "e42_xapp",           # E42 control - can use any xapp_id
    "MOC-004": "e42_xapp",           # iApp response handler - forged ID
    "MOC-005": "e42_xapp",           # agent-side ownership bypass via E42
    "MOC-006": "e42_xapp",           # E42 setup - no ownership verification

    # unbounded_allocation -> rapid E42 setup connections
    "UA-001": "unbounded_alloc",     # agent-side unbounded state
    "UA-002": "unbounded_alloc",     # iApp subscription state
    "UA-003": "unbounded_alloc",     # E42 setup xApp slot allocation
    "UA-004": "unbounded_alloc",     # iApp control state
    "UA-005": "unbounded_alloc",     # E2 setup repeated registrations
    "UA-006": "unbounded_alloc",     # RIC indication handler state

    # residual_state -> abrupt disconnect/reconnect
    "RS-001": "residual_state",      # E42/iApp cleanup path
    "RS-002": "residual_state",      # iApp sockaddr map stale entry
    "RS-003": "residual_state",      # E2 node reconnect stale state
    "RS-004": "residual_state",      # RIC pending event cleanup
    "RS-005": "residual_state",      # iApp subscription rebind
    "RS-006": "residual_state",      # agent subscription duplicate
}

# Which candidates are directly testable (PoC exercises the exact code path)
DIRECT_MATCH = {
    "cfcc2d3f",   # absent_ie -> decoder assert (exact match)
    "MIV-005",    # duplicate_e2_setup -> add_map_e2_node_sad assert
    "MIV-003",    # e42_xapp -> find_ric_req_map_ric_id assert (sub delete path)
    "MOC-002",    # e42_xapp -> find_ric_req_map_ric_id assert (ownership bypass)
}


def main() -> None:
    print("FlexRIC Testbed Batch Execution")
    print(f"Results file: {RESULTS_FILE}")

    # Load candidates
    with open(RESULTS_FILE) as f:
        candidates = json.load(f)
    print(f"Loaded {len(candidates)} candidates")

    # Initialize
    print("\nInitializing testbed runner...")
    runner = TestbedRunner(poc_timeout=15)
    detector = CrashDetector()

    # Run each distinct PoC template once
    templates = {
        "absent_ie": {
            "builder": build_absent_ie_poc,
            "needs_agent": False,
            "needs_asn": False,
            "state_change": False,
        },
        "duplicate_e2_setup": {
            "builder": build_duplicate_e2_setup_poc,
            "needs_agent": True,
            "needs_asn": True,
            "state_change": False,
        },
        "forged_sub_response": {
            "builder": build_forged_sub_response_poc,
            "needs_agent": False,
            "needs_asn": True,
            "state_change": False,
        },
        "e42_xapp": {
            "builder": build_e42_xapp_poc,
            "needs_agent": True,
            "needs_asn": True,
            "state_change": False,
        },
        "unbounded_alloc": {
            "builder": build_unbounded_alloc_poc,
            "needs_agent": True,
            "needs_asn": True,
            "state_change": True,
        },
        "residual_state": {
            "builder": build_residual_state_poc,
            "needs_agent": True,
            "needs_asn": True,
            "state_change": True,
        },
    }

    poc_results: dict[str, tuple[TestbedResult, bool, str, str]] = {}

    for tpl_name, tpl_config in templates.items():
        c_source = tpl_config["builder"]()
        result = run_poc_template(
            runner, tpl_name, c_source,
            needs_agent=tpl_config["needs_agent"],
            needs_asn=tpl_config["needs_asn"],
        )
        confirmed, verdict, evidence = analyze_result(
            detector, result,
            state_change_poc=tpl_config["state_change"],
        )
        poc_results[tpl_name] = (result, confirmed, verdict, evidence)

        print(f"\n  Result: confirmed={confirmed}, verdict={verdict}")
        if evidence:
            print(f"  Evidence: {evidence[:200]}")

        # Wait between runs to let ports free up
        print("  Waiting 5s for port cleanup...")
        time.sleep(5)

    # Map results to candidates
    print(f"\n{'='*60}")
    print("Mapping results to candidates")
    print(f"{'='*60}")

    confirmed_count = 0
    for cand in candidates:
        cid = cand["candidate_id"]
        tpl_name = POC_ASSIGNMENT.get(cid, "absent_ie")

        if tpl_name not in poc_results:
            cand["confirmed"] = False
            cand["log_evidence"] = "No PoC template available"
            continue

        _, tpl_confirmed, tpl_verdict, tpl_evidence = poc_results[tpl_name]

        if tpl_confirmed:
            if cid in DIRECT_MATCH:
                cand["confirmed"] = True
                cand["log_evidence"] = tpl_evidence
                confirmed_count += 1
                print(f"  {cid}: CONFIRMED (direct match via {tpl_name})")
            else:
                # Class-only: the template crashed, but at another site of the same
                # pattern class, NOT this candidate's exact path. Not a confirmation.
                # (Was an "indirect confirmation" that inflated the count — removed.)
                cand["confirmed"] = False
                cand["log_evidence"] = (
                    f"[class-only: {tpl_name} crashed at another site of this pattern; "
                    f"not an exact-path confirmation of {cid}] {tpl_evidence}"
                )
                print(f"  {cid}: NOT CONFIRMED (class-only via {tpl_name}, not exact path)")
        else:
            cand["confirmed"] = False
            cand["log_evidence"] = (
                f"[{tpl_name} PoC did not crash RIC] {tpl_evidence}"
            )
            print(f"  {cid}: NOT CONFIRMED ({tpl_name} did not crash)")

    # Save results
    print(f"\n{'='*60}")
    print(f"Summary: {confirmed_count}/{len(candidates)} candidates confirmed")
    print(f"{'='*60}")

    with open(RESULTS_FILE, "w") as f:
        json.dump(candidates, f, indent=2)
    print(f"Results saved to {RESULTS_FILE}")


if __name__ == "__main__":
    main()
