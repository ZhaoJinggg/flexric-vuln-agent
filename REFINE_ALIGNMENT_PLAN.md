# Pipeline Refine-Alignment Plan (align `agent_pipeline/` with iFinder's reference EA)

Date: 2026-11-21. Goal: bring our Exploitation stage up to iFinder's method, centred on the
**per-candidate PoC refine loop** that Task 3 admits is missing (Figure 1, Section 3). This is a
code-refinement task against the iFinder reference artifact, not the MINO pilot.

## 0. Source of truth / where code lives
- **Edit here (git):** `C:\Users\Jacob\...\agent_pipeline\` (the committed repo).
- **Run here (testbed):** WSL2 `Ubuntu-22.04`, FlexRIC build `/home/jacob/src/flexric`
  (`build/examples/ric/nearRT-RIC`, `build/examples/emulator/agent/emu_agent_gnb`), pipeline copy
  `/home/jacob/src/agent_pipeline` (NOT git). Sync Windows → WSL before each run.
- Reference: `iFinder_upstream/src/ifinder/` (clone of github.com/LinZiyuu/iFinder). Reuse NONE of it
  verbatim (PolyForm NC + project decision to reimplement); use it only as the design to match.

## 1. Gap analysis — iFinder reference vs ours

| # | Aspect | iFinder (`iFinder_upstream/src/ifinder/`) | Ours now (`agent_pipeline/`) | Action |
|---|--------|-------------------------------------------|------------------------------|--------|
| G1 | **PoC refine loop** | EA `exploitation.py`: `MultiTurnSession`, `MAX_REFINE_ITERATIONS` attempts; each = reset NF → run PoC → L1 crash regex → L2 LLM judge → if not triggered, `build_refinement_prompt(logs)` → agent **edits PoC file** → re-run. Teardown-crash attribution. | `agents/exploitation.py` `.run()` only does **static characterization**. `execute_on_testbed`/`refine_poc` exist but are **dead code** (never called by `main.py`). `run_testbed.py` runs 6 fixed templates **once each**, maps by class. | **Build a real per-candidate refine loop.** |
| G2 | **Per-candidate PoC** | One PoC file per candidate: `poc/<id>/main.go`; EA reads the target codec first. | 6 hardcoded C-string builders (`poc_builder.py`) mapped to 26 candidates via `POC_ASSIGNMENT`. | Seed per-candidate PoC from the class template, then let the loop mutate it. |
| G3 | **Oracle (LogJudge)** | Separate tool-less single-turn judge (`agents/oracle.py`): must quote an evidence log line; conservative (`confirmed:false` when ambiguous). | `run_testbed.analyze_result` greps stdout for the string `"CONFIRMED"` / `"without bound"` — the over-count source (12 self-reported). | Add a real `LogJudge` oracle; delete the string-grep confirmation. |
| G4 | **Reset-per-attempt + teardown attribution** | `testbed.reset()` before every attempt; a fatal stop-code on teardown is attributed to the prior attempt's PoC. | RIC restarted per template run; nothing per refine iteration. | Fold into the new loop (runner already restarts RIC each `run_poc`). |
| G5 | Structured report tool (MCP) | DA reports via schema-enforced MCP tools. | Free-text JSON regex parsing. | **Out of scope** for this task (note as future alignment). |
| G6 | EA model | `config.DEFAULT_MODEL` | hardcoded `claude-opus-4-8` in `main.py` | Keep 4.8 (correct for this work); make it a config constant. |

## 2. Design decisions
- **D1 — Keep our raw Anthropic SDK; do NOT adopt `claude-agent-sdk`.** We replicate iFinder's refine
  *semantics*, not its SDK. Rationale: we already have a working `_run_tool_loop` + `TestbedRunner`;
  adopting `claude-agent-sdk` adds a `claude` CLI dependency in WSL and a bigger rewrite. (Alternative
  noted; rejected for scope.)
- **D2 — Orchestrator owns file-write + compile + run; the LLM proposes PoC source as text.** Each
  attempt: LLM returns a complete C PoC (or a targeted revision) → orchestrator writes
  `poc/<id>/main.c`, compiles + runs via `TestbedRunner` → feeds back compile errors + RIC logs. This
  is an intentional divergence from iFinder (which gives the agent Write/Bash tools): it is more
  deterministic, keeps the model out of the raw testbed shell, and is easier to audit. Document it in
  the report's "differences we kept."
- **D3 — Confirmation stays two-layer and evidence-bound.** L1 = `CrashDetector` (exit code + assert
  regex, already solid). L2 = new `LogJudge` that must quote a RIC-log line and defaults to
  unconfirmed. **Remove** stdout-string confirmation. A state-change verdict requires real
  victim/RIC-state evidence, never a PoC printing "CONFIRMED" (honesty guardrail from the notes).
- **D4 — Honesty / no regression.** The refine loop must not inflate counts. Target: the 4 real
  crashes still fire *through the loop*, and we measure whether any previously class-only candidate
  becomes an exact-path confirmation. Report delta vs the Task-3 ledger honestly (could be +0).
- **D5 — Cost control.** `MAX_REFINE_ITERATIONS = 3` (iFinder uses 5). Validate on a **subset** first
  (the 4 known-crash candidates + 1–2 non-crash), not all 26 blindly.

## 3. Work items (ordered)

- **W1. `agents/oracle.py` (new) — `LogJudge`.** Single `_run_tool_loop`-free call (reuse base client,
  no tools). Input: candidate + RIC log tail. Output JSON: `{confirmed, signal_type in
  {crash,audit,behavior,state,none}, evidence (quoted log line), reasoning}`. Reject `confirmed:true`
  without a non-empty `evidence` that is a substring of the logs.
- **W2. `testbed/poc_builder.py` — parameterized per-candidate seed.** Add
  `seed_poc_for_candidate(candidate) -> (c_source, needs_agent, needs_asn)` returning the class
  template as a **starting point** written to a per-candidate path. Keep existing builders.
- **W3. `agents/exploitation.py` — real refine loop.** New method
  `exploit_candidate(candidate) -> ExploitationOutcome`:
  1. seed `poc/<id>/main.c`;
  2. for attempt 1..N: compile+run (`TestbedRunner.execute_poc_full`); L1 `CrashDetector`; if crash →
     CONFIRMED(crash, exact site). else L2 `LogJudge`; if confirmed → CONFIRMED(state, quoted line).
     else build refinement prompt (compile error or log tail + the candidate's target site) → LLM
     returns revised C → overwrite `main.c` → loop;
  3. budget exhausted → UNCONFIRMED with last-logs tail.
  Record `attempts`, `refinements[]`, `evidence`, `exact_path` (bool: crash site == candidate site).
- **W4. Orchestrator wiring.** Replace `run_testbed.py`'s class-map with a per-candidate driver
  (`run_testbed_refine.py` or extend `main.py --mode exploit`): iterate feasible candidates, call
  `exploit_candidate`, write `results_full.json` with real per-candidate verdicts + an honest
  ledger (real_crash / state_confirmed / unconfirmed; exact-path vs class-only). Keep
  `relabel_honest.py` semantics but now driven by real per-candidate runs.
- **W5. Config.** `MAX_REFINE_ITERATIONS`, EA model, timeouts → `config/llm_settings.yaml`.

## 4. Subagent strategy (model: **Opus 4.8** — 5.5 refuses this work)
- **SA-impl (implementer):** one Agent, Opus 4.8, isolation=worktree, implements W1–W5 against the
  Windows repo. Brief it with this plan + the exact iFinder reference files to match; framed as
  reimplementing a test harness for a course security project on authorized local FlexRIC.
- **SA-validate (independent reviewer):** separate Agent, Opus 4.8, reads ONLY the produced code (not
  SA-impl's rationale) + the iFinder reference, and checks: loop semantics match G1/G4; no
  stdout-string confirmation remains (G3); oracle rejects unquoted evidence; no fabricated/inflated
  counts; compiles. Returns defects, not approval.
- I (main) do the WSL testbed runs myself (subagents can't reliably drive WSL), on the subset (D5),
  and reconcile numbers. On any subagent cyber-safeguard refusal: rewrite with code-review/test-harness
  framing and retry on 4.8; do not escalate to the user.

## 5. Validation gates (all must pass before "done")
1. Code compiles; `python -m agent_pipeline...` imports clean.
2. SA-validate returns no CONFIRMED defects (or they're fixed).
3. On WSL: the 4 known-crash candidates (`cfcc2d3f`, `MIV-005`, `MIV-003`/`MOC-002`) still reach
   CONFIRMED(crash) **through the loop**, at their exact assert sites.
4. At least one non-crash candidate exercised end-to-end; verdict is honest (likely UNCONFIRMED
   without MINO — that's the expected, correct result and motivates the MINO pilot).
5. No count is higher than what real per-candidate runs support; ledger regenerated from runs.

## 6. Risks
- **R1 Re-running changes the ledger.** Mitigate: subset-first; report delta honestly; keep old ledger.
- **R2 ASN.1 PoC compile fragility** (gcc-10, `libnear_ric.a`): the loop must surface compile errors to
  the LLM as refinement input (not silently fail).
- **R3 Flaky testbed** (port reuse, timing): runner already cleans up; add a settle delay + 1 retry on
  "RIC failed to start" before calling an attempt UNCONFIRMED.
- **R4 Subagent refusal** on 5.5 → use 4.8 (handled). 4.8 refusal → re-frame as authorized test harness.
- **R5 Scope creep into MINO.** This task stops at the generic refine loop; MINO (state oracle for
  37233) is the separate pilot, tracked in memory `pilot-mino-state-oracle`.
