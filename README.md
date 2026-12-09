# FlexRIC Vulnerability Discovery Pipeline

An iFinder-style autonomous vulnerability **discovery + confirmation** pipeline for the
O-RAN Near-RT RIC (FlexRIC v2.0.0). LLM agents propose candidate weaknesses in the
E2AP/E2SM attack surface; **deterministic oracles** confirm them on a live testbed *by
observation* — crash site-matching, differential measurement, and multi-tenant
non-interference (MINO).

SEC 521 Network Security — course project artifact. This `README` covers setup, the
command to reproduce the main result, required resources, expected run time, and the
reused components (SEC 521 §7.5).

> **All commands below run from the repository root** (the parent of this
> `agent_pipeline/` directory), because the package is invoked as `python -m
> agent_pipeline...`.

## Required resources

| Resource | Requirement |
|---|---|
| OS (driver) | Windows 11 (the pipeline driver runs here) |
| OS (testbed) | WSL2 Ubuntu-22.04 with **FlexRIC v2.0.0 built** at `/home/<user>/src/flexric/build/` |
| Python | 3.10+ on the Windows side |
| GPU | **Not required** — no model training; inference is via a hosted API |
| API | `ANTHROPIC_API_KEY` for the LLM stages (discovery / vetting / exploitation) |
| API budget | ~0 for the deterministic runners; a full `--mode full` run is ~\$0.x on `claude-haiku-5-5`, ~\$23 on `claude-sonnet-5-5` |

The **deterministic confirmation runners** (e.g. `run_mino`) need only WSL + a built
FlexRIC — **no API key and no API cost**. Only the LLM discovery/exploitation stages
call the API.

## Setup

```bash
pip install -r agent_pipeline/requirements.txt          # anthropic, pyyaml, rich, python-docx
echo "ANTHROPIC_API_KEY=sk-ant-..." > .env              # git-ignored; LLM stages only
```

FlexRIC must already be built in WSL. Verify the three binaries exist:

```bash
wsl -d Ubuntu-22.04 bash -lc 'ls ~/src/flexric/build/examples/ric/nearRT-RIC \
  ~/src/flexric/build/examples/emulator/agent/emu_agent_gnb \
  ~/src/flexric/build/examples/xApp/c/monitor/xapp_kpm_moni'
```

## Reproduce the main result

**Main result — MINO confirms CVE-2026-37233 (cross-principal non-interference) by
observation.** Deterministic; no API key required. Expected run time **≈ 1.5–2 min**
(two ~35 s measurement windows).

```bash
python -m agent_pipeline.runners.run_mino --victim-dur 35 --wsl-distro Ubuntu-22.04
```

The runner takes two passes on the *same* live FlexRIC stack, both using only
legitimate xApp operations:

- **CONTROL** — the victim KPM-monitor xApp alone.
- **TEST** — the victim plus a second xApp that subscribes and unsubscribes early.
  Both are assigned RIC Request ID 1; the flawed ownership check lets the second
  principal's delete remove the victim's subscription.

Expected verdict (`agent_pipeline/results/mino_result.json`): the victim's indication
rate **collapses ≈ 16.8 → 1.2 ind/s (~93 % loss) while the RIC stays alive** — a
cross-principal state change FlexRIC's own logs cannot witness. A reference capture of
this output is committed at `results/mino_result.json` for comparison.

## Full agentic pipeline

`--mode full` is the end-to-end chain: **Discovery → Vetting → Agentic Exploitation
(with orchestrator confirmation)** over all 9 patterns (PA1, PA2, PB1–PB3, PC1,
PD1–PD3). It is LLM-driven (needs the API key), non-deterministic, and Stage 3 confirms
each feasible candidate on the live testbed, so wall-time scales with the candidate
count — expect several minutes to tens of minutes; **measure on your own setup before
relying on a slot**. Outputs: `results/results_full.json` + `results/honest_ledger_full.json`.

```bash
# End-to-end (discovery + confirmation) over all patterns
python -m agent_pipeline.main --source <flexric-source> --mode full --model claude-haiku-5-5

# Discovery only, all patterns (LLM, no testbed)
python -m agent_pipeline.main --source <flexric-source> --mode discovery_only

# Discovery for ONE pattern (LLM, no testbed)
python -m agent_pipeline.main --source <flexric-source> --mode single --pattern PB1

# Evaluation harness across configurations
python -m agent_pipeline.main --source <flexric-source> --mode evaluate
```

`--model` defaults to `claude-haiku-5-5` (cheapest); pass `claude-sonnet-5-5` for
higher quality. See `python -m agent_pipeline.main --help` for all flags.

### Other confirmation runners (`agent_pipeline/runners/`)

```bash
python -m agent_pipeline.runners.run_testbed          # crash-confirmation sweep
python -m agent_pipeline.runners.run_testbed_refine   # iFinder-style PoC refine loop
python -m agent_pipeline.runners.run_37221_confirm    # per-CVE crash harnesses
python -m agent_pipeline.runners.run_37226_confirm
python -m agent_pipeline.runners.run_37230_confirm
python -m agent_pipeline.runners.run_37234_confirm
python -m agent_pipeline.runners.run_dos_confirm
```

`runners/` also holds clean-room helpers `_cr_stash_ea.sh` / `_cr_restore_ea.sh`, which
physically stash the ground-truth answer key and per-CVE harnesses so the exploitation
agent runs blind.

## Directory layout

```
agent_pipeline/
├─ main.py            # CLI entrypoint: discovery / vetting / exploitation, evaluation
├─ spec_loader.py     # O-RAN spec ingestion
├─ agents/            # LLM agents: discovery, vetting, agentic exploitation, oracle/judge
├─ generation/        # ScenarioSpec generation + live scenario runner (incl. no-API path)
├─ confirmation/      # oracles: crash detector, measurement, non-interference, dispatcher
├─ testbed/           # FlexRIC driver, PoC builder, vendored E2AP codec, stateful session
├─ evaluation/        # evaluation harness
├─ schema/            # data schemas
├─ prompts/           # agent prompt templates
├─ config/            # patterns.yaml, entry_points.yaml, ground_truth.yaml
├─ results/           # run outputs and captured evidence (reference captures live here)
└─ runners/           # CLI runners + per-CVE confirmation harnesses + clean-room scripts
```

## Reused components (cited and separated)

Our own contribution is the `agent_pipeline/` package (discovery/vetting/exploitation
agents, the ScenarioSpec layer, and the three confirmation oracles). It builds on:

- **FlexRIC v2.0.0** — OpenAirInterface's O-RAN Near-RT RIC; the target platform and
  live testbed (nearRT-RIC + emulated E2 node + KPM-monitor xApp). Built separately in
  WSL; not included in this repository.
- **iFinder** — the agentic discovery-and-confirmation methodology this pipeline adapts
  (backward reachability discovery; model-writes / orchestrator-confirms exploitation).
  Its artifact is publicly available but **not reused as code**; we reimplement the
  method against FlexRIC and add the non-crash oracles (measurement, MINO).
- **E2AP ASN.1/PER codec** under `testbed/e2ap_codec/` — generated from FlexRIC's own
  `v2_03` ASN.1 definitions (asn1c); vendored to decode/mutate/re-encode outer E2AP PDUs
  with valid constraints.
- **Python libraries** — `anthropic` (model API), `pyyaml`, `rich`, `python-docx`.

CVE identifiers referenced (e.g. CVE-2026-37233) are published records on cve.org;
confirmation here is by independent observation on the testbed, not by reusing any
upstream PoC.

## Notes and limitations

- Software-only evaluation on an emulated E2 node: results establish protocol- and
  RIC-level behavior, **not** over-the-air or real-time performance.
- LLM stages are non-deterministic; the committed `results/*.json` are reference
  captures, and the deterministic runners (`run_mino`, `run_*_confirm`) are what
  reproduce a verdict repeatably.
