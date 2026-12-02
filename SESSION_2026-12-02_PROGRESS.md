# Session progress — 2026-12-02 (Task 4 pilot: autonomous vuln discovery+confirmation on FlexRIC)

Resume doc. Covers what was built, the honest results, the architecture, the boundaries,
and the open next steps. Earlier context: `SESSION_2026-12-01_PROGRESS.md`,
`IFINDER_REFLECTION.md`, `MINO_DESIGN.md`.

---

## 0. One-paragraph state

The pipeline is **Discovery → Vetting → EA (reproduce + confirm)** with three confirmation
oracles. This session added **XER arbitrary-field message crafting** (crash classes),
**per-candidate MINO** (authorization class, no fixed harness), ran a **full autonomous eval
over 29 feasible candidates**, produced an **honest ledger (6/8 ground-truth CVEs reproduced
system-level)**, and made **baseline acquisition autonomous by observation**. All code
committed (see §6).

---

## 1. Capabilities built this session

### 1a. XER arbitrary-field message crafting (crash classes) — commits 464fe99, ae0bd8e
- FlexRIC's shipped E2AP codec is binary-only (no XER). Regenerated a 2nd E2AP codec with
  **velichkov/asn1c** (aligned PER + XER), vendored at
  `testbed/e2ap_codec/e2ap_xer_codec/` (~383 files, builds without asn1c at runtime).
- `testbed/e2ap_codec/e2ap_xer_tool.c`: PER→XML (every field visible) and XML→PER
  (constraints enforced — out-of-range edit rejected). Byte-exact round-trip verified.
- `codec.py`: `build_xer / baseline_xml / xml_to_c_array`.
- Agent (`agents/exploitation_agentic.py`): **XER is the SOLE message-crafting path** —
  `get_e2ap_baseline_xml` + `encode_e2ap_xml`. `generate_e2ap_variant` (per-field C setter)
  **deleted**. `_CODEC_ENGINES` = {unchecked_reference, duplicate_e2_node, absent_field}.
- PB3-003 reaches its real deep site **plugin_ric.c:204** autonomously via XER (1 attempt).
- Model default = **claude-opus-4-5** (sonnet-5-5 REFUSES the exploitation task).

### 1b. Per-candidate MINO (authorization class) — commit 0d417bd
- Was: fixed 37233 dual-KPM-monitor harness. Now: `run_mino.run_with_attacker()` keeps the
  **victim** (KPM monitor + indication-rate counting) as generic observability but runs an
  **attacker compiled from the candidate's own scenario** (`scenario_runner._compile_mino_attacker`,
  forged-identity E42 op defaulting to the victim's RIC Request ID=1 / RAN-func=2).
- End-to-end (PD1-001, Opus 4.5): LLM proposes scenario → attacker compiled → victim stream
  17.6→2.4 ind/s (86% collapse), RIC alive → MINO confirms. No hand-written harness.

### 1c. Baseline acquisition by OBSERVATION — commit a9d3a06
- XER needs a valid benign baseline per message type. **random_fill synthesis FAILED**
  (`asn_random_fill` segfaults on E2AP's information-object open types — kept as
  `e2ap_randfill.c`, a clean negative result: you cannot *synthesize* E2AP messages).
- **Observation is the answer (MiTM paradigm, cf. ORANClaw):**
  `capture.refresh_baselines()` runs a benign RIC + emu_agent + KPM-monitor session (the
  xApp's exit does a full subscribe→indications→unsubscribe cycle), captures the E2 SCTP
  flow, carves one message per type, classifies by (procedureCode, present), saves canonical
  `obs_<MSG_TYPE>.per`. One ~18s session → **7 E2AP types** (E2 Setup req/resp, RIC
  Subscription req/resp, Indication, Subscription-Delete req/resp), all XER-editable.
- `_resolve_baseline(msg)` **auto-captures on demand** → no baseline is hand-supplied.
- One-time: `sudo setcap cap_net_raw,cap_net_admin+ep /usr/bin/tcpdump` (user ran it).

---

## 2. Honest results — full eval over 29 feasible candidates (autonomous, ~$4)

Raw confirmed **20/29** (10 crash + 5 authz MINO + 5 resource). Routing:
- **crash** (PB2/PB3) → agentic EA (XER), confirmed by CrashDetector(site-matched)/LogJudge
- **resource** (PC1/PD3) → scenario pipeline (`_compile_unbounded`/`_compile_residual` +
  MeasurementOracle reading real @@-markers)
- **authz** (PD1/PD2) → scenario pipeline (forged-delete attacker + MINO)

### Ground-truth CVE reproduction — **6/8 system-level**
| CVE | how | status |
|---|---|---|
| 37230 unchecked_ref | plugin_ric.c:204 (XER, true deep site) | ✅ |
| 37221 unchecked_ref | assoc_rb_tree.c:457 (its REAL site) | ✅ |
| 37233 ownership | MINO | ✅ |
| 37235 identity | MINO | ✅ |
| 34034 unbounded | MeasurementOracle (DoS) | ✅ |
| 37234 residual | MeasurementOracle | ✅ |
| 37226 E42 sub-request | needs E42AP codec (XER can't decode E42) | ✗ |
| 37225 absent_field | 0 discovery candidates; XER can't omit mandatory IE | ✗ |

Ledger: `results/full_eval_honest_ledger.json` (+ `full_eval_autonomous.json`,
`full_eval_authz.json`, `full_eval_resource.json`).

**IMPORTANT correction made this session:** `verify_8cve.json` mis-attributed 37221/37226/37230
all to `reg_e2_nodes.c:143` (a generic-starter incidental crash). The REAL sites (from the
hand-harnesses `crash_37221_result.json` / `crash_37226_result.json`) are 37221→
assoc_rb_tree.c:457, 37226→msg_handler_iapp.c:343, 37230→plugin_ric.c:204. Re-scoring against
the real sites lifted 5/8 → **6/8**.

---

## 3. Claim discipline (do NOT overclaim)

- **"System reproduced CVE X"** requires Discovery → Vetting → EA all end-to-end on their own.
  Hand-feeding a candidate to EA only shows **EA-reach** ("given a target, EA builds a PoC and
  hits the site"), NOT system reproduction. So **6/8 is the system ceiling**; 37225 (whole
  class 0 candidates) and 37226 (class found, this instance not) are **discovery coverage gaps**
  — cannot be "fixed" by hand-writing candidates without dropping to an EA-only claim.
- **LogJudge over-count:** of 10 crash confirms, only **4 are site-matched** (rigorous).
  6 LogJudge confirms re-count the same sites — `assoc_rb_tree.c:457` is a GENERIC
  `"key not found in tree"` assert reached by many mechanisms via `stop_pending_event`.
  → tightening LogJudge to respect function-level site-matching is the top credibility fix.
- **Resource/authz PoCs are deterministic builders**, not LLM-authored novel code (LLM gave
  no usable trigger → builder fallback). Honest: autonomous CONFIRMATION, template GENERATION.
- **Confidence ranking:** crash (RIC's own abort at predicted site) > MINO (independent victim
  observation + differential control) > measurement (count self-emitted by the attack, trusted
  only because the emitting code is a fixed audited builder).

---

## 4. Architecture / key files

- `agents/exploitation_agentic.py` — agentic EA; XER tools; crash classes; L1 CrashDetector
  (site-matched) → L2 LogJudge → L3 MeasurementOracle. `_resolve_baseline` auto-captures.
- `generation/{scenario_generator,scenario_runner,refine_loop,run_autonomous}.py` — scenario
  pipeline (resource + authz). `run_autonomous.run(candidate_ids, budget, model)` is the driver.
- `run_mino.py` — MINO; `run_with_attacker()` (per-candidate), `run()` (fixed, fallback).
- `confirmation/{dispatcher,noninterference_oracle,measurement_oracle,crash_detector}.py`,
  `agents/oracle.py` (LogJudge).
- `testbed/e2ap_codec/` — `e2ap_xer_tool.c`, `e2ap_xer_codec/` (vendored), `capture.py`
  (refresh_baselines), `codec.py`, `gen_baselines.c` (constructor path, superseded), `e2ap_randfill.c`
  (negative result).
- `testbed/runner.py` — TestbedRunner (compile_poc / execute_poc_full), `_wsl_run`.

---

## 5. Environment / how to re-run

- WSL **Ubuntu-22.04**; FlexRIC at `/home/jacob/src/flexric` (build at `.../build`).
- **Run Python INSIDE WSL** (native paths + testbed). Pattern:
  `wsl -d Ubuntu-22.04 -- bash -lc "cd '/mnt/c/Users/Jacob/Assignments/Couse Project SEC-521'; python3 <script>"`.
- API key: `.env` present; use `load_dotenv(find_dotenv(usecwd=True), override=True)` — the
  login shell exports an empty ANTHROPIC_API_KEY that overrides otherwise.
- Nested `wsl bash -c "...$VAR..."` eats shell variables — **put multi-step shell in a .sh file**
  and run the file (`tr -d '\r' < file.sh | bash` or write then `bash file`).
- asn1c: **velichkov fork** built at `/tmp/asn1c_vel` (ephemeral; the vendored codec means it is
  NOT needed at runtime). apt-0.9.28 can't parse E2AP; vlm-master lacks aligned PER.
- tcpdump has cap_net_raw (setcap done, one-time).
- Full eval driver (scratchpad, may need recreating): routes crash→agentic EA, authz+resource→
  scenario pipeline, writes `full_eval_*`. Single-candidate agentic EA: build a Candidate from
  `discovery_v2.json`, call `AgenticExploitationAgent(FLEXRIC_SRC, model="claude-opus-4-5").exploit(cand)`.

---

## 6. Commits this session (branch: master)
- `464fe99` e2ap_codec: XER bridge (tool + vendored velichkov codec + gen_baselines)
- `ae0bd8e` exploitation_agentic: XER as the sole message-crafting path (delete generate_e2ap_variant)
- `0d417bd` mino: per-candidate non-interference (drop fixed 37233 harness)
- `a9d3a06` e2ap_codec: learn XER baselines by OBSERVATION (benign capture); random_fill negative result
- (earlier: `95f6fb1` first codec-into-EA wiring)
- Result `.json` files are untracked by convention (not committed).

---

## 7. Open next steps / decisions
1. **Re-run full eval with observed baselines** — confirm the pipeline still reproduces 6/8
   end-to-end now that baselines come from observation (not hand-supplied).
2. **Tighten LogJudge (site-matching)** — collapse the 6 over-counts; makes 6/8 bulletproof.
   Highest-value credibility fix.
3. **Write up Task 4 report** — results (6/8 + MINO novelty + XER true-site), the honest
   boundaries (claim discipline §3), the three-oracle confidence ranking, baseline-by-observation.
4. **(Optional, low priority) close the 2 gaps** — both would only prove EA-reach, NOT system
   reproduction (discovery gaps): 37226 needs an E42AP XER codec (regenerate from
   `e42ap_v2_03.asn` with velichkov; velichkov compiles the grammar) + routing; 37225 needs an
   absent_field candidate + the `_compile_e2_truncated` byte-truncation builder (XER can't omit
   a mandatory IE).
