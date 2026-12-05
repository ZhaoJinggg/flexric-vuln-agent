# Authored ScenarioSpecs — the no-API (Claude Code / subscription) generator input

Each `<candidate_id>.json` here is a serialized **ScenarioSpec** (design B §4) that a
Claude Code subagent authored on the subscription (no Anthropic API credit). It is the
`propose` output of `FileScenarioGenerator` (design B §6). An optional
`<candidate_id>.rev<N>.json` is the subagent's §6 *refine* for attempt N; absent means the
proposed spec was the final answer.

Run them through the identical B loop the API path uses:

```bash
python -m agent_pipeline.generation.run_autonomous \
    --generator file --candidates sim --candidate-ids PC1-SIM-001
```

This replays the authored spec → `LiveScenarioRunner` (fresh RIC) → `CompositeReachPredicate`
→ `ConfirmationDispatcher.judge_signal`. **Model generates, orchestrator confirms** (§2):
nothing here is a verdict — confirmation is the dispatcher's job.

For external reproduction without Claude Code, swap `--generator file` for
`--generator llm` (Anthropic API, `LLMScenarioGenerator`) on the same candidates; the rest
of the loop is unchanged.

## Spec shape

```json
{
  "candidate_id": "PC1-SIM-001",
  "pattern_id": "PC1",
  "engine": "unbounded_allocation",
  "actors":  [ {"role": "...", "actor_id": "...", "lifetime": "..."} ],
  "setup":   [ {"kind": "<PrimitiveKind>", "actor_id": "...", "params": {...}} ],
  "trigger": [ {"kind": "send_e2_message", "params": {"message_type": "...", "fields": {...}}} ],
  "target":  {"predicted_site": "file.c:line", "class_predicate": "..."}
}
```

`trigger` params may carry the PoC directly as `c_full_source` (a complete C program) or
`c_attack_function` + `c_attack_call` (injected into the testbed skeleton) — the
"full-generation" mode in `scenario_spec.py`. When they do not, the runner compiles the
spec's engine + numeric knobs through the existing `poc_builder` templates. Either way the
spec is the single, bounded source of the attempt (design §2: no free-floating `/tmp/*.c`).
