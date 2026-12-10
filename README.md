# FlexRIC Vulnerability Discovery Pipeline

An iFinder-style autonomous vulnerability **discovery + confirmation** pipeline for the
O-RAN Near-RT RIC (FlexRIC v2.0.0). LLM agents propose candidate weaknesses in the
E2AP/E2SM attack surface; **deterministic oracles** confirm them on a live testbed *by
observation* — crash site-matching, differential measurement, and multi-tenant
non-interference (MINO).

SEC 521 Network Security — course project artifact. This `README` covers setup, the
command to reproduce the main result, required resources, expected run time, and the
reused components (SEC 521 §7.5).

> **This repository *is* the `agent_pipeline` package** — its files sit at the repo
> root. Because the package is invoked as `python -m agent_pipeline...`, clone it into a
> directory named `agent_pipeline` and run every command below from that directory's
> **parent**:
>
> ```bash
> git clone https://github.com/ZhaoJinggg/flexric-vuln-agent.git agent_pipeline
> # stay in this parent directory; it now contains ./agent_pipeline
> ```

## Required resources

| Resource | Requirement |
|---|---|
| OS (driver) | Windows 11 (the pipeline driver runs here) |
| OS (testbed) | WSL2 Ubuntu-22.04 with **FlexRIC v2.0.0 built** at `/home/<user>/src/flexric/build/` |
| Python | 3.10+ on the Windows side |
| API | `ANTHROPIC_API_KEY` for the LLM stages (discovery / vetting / exploitation) |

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

**Main result — the end-to-end pipeline evaluation on FlexRIC v2.0.0 against eight
disclosed CVEs.** Discovery locates **8/8** ground-truth sites and proposes 63
candidates across 9 patterns; confirmation yields 52 ledger entries that reduce, under
an iFinder-aligned counting rule, to **39 distinct findings**, with **CVE recall 8/8**.
The contribution is porting iFinder's agentic discovery-and-confirmation to the Near-RT
RIC and adding **two oracles for silent (non-crash) bugs** — MINO (dual-xApp
non-interference) and a residual-state/resource oracle — which are the *only* route to
three CVEs (CVE-2026-37233, -37235, -37234) that leave the RIC alive and write no
distinguishing crash log. **Six of the eight CVEs are confirmed fully autonomously by
the pipeline; two require hand-built per-CVE harnesses** (future work) — keep these
numbers separate; the combined 8/8 recall is not an autonomous-only result.

Reproduce it with the full pipeline (LLM-driven, needs the API key). Stage 3 confirms
each feasible candidate on the live testbed, so wall-time scales with the candidate
count — **several minutes to tens of minutes; measure on your own setup**. Outputs:
`results/results_full.json` + `results/honest_ledger_full.json` (CVE recall + distinct-
finding ledger). Reference captures of both are committed under `results/`.

```bash
# End-to-end (discovery + vetting + exploitation/confirmation) over all patterns
python -m agent_pipeline.main --source <flexric-source> --mode full --model claude-opus-4-5-20251101

# Discovery only, all patterns (LLM, no testbed)
python -m agent_pipeline.main --source <flexric-source> --mode discovery_only

# Discovery for ONE pattern (LLM, no testbed)
python -m agent_pipeline.main --source <flexric-source> --mode single --pattern PB1

# Evaluation harness across configurations
python -m agent_pipeline.main --source <flexric-source> --mode evaluate
```

`--model` defaults to `claude-opus-4-5-20251101` — the model pinned in
`config/llm_settings.yaml` so runs match the reference; lighter models tend to refuse
the security-testing prompts. See `python -m agent_pipeline.main --help` for all flags.

`runners/` also holds clean-room helpers `_cr_stash_ea.sh` / `_cr_restore_ea.sh`, which
physically stash the ground-truth answer key and per-CVE harnesses so the exploitation
agent runs blind.

## Directory layout

The repository root is the package itself (clone it as `agent_pipeline/`):

```
agent_pipeline/        # == this repository root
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
