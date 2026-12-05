# patterns_v2 confirmation — objective recount (2026-12-01)

## What changed
The agentic EA (`exploitation_agentic.py`) now derives `confirmed` / `crash site` from
**the RIC's own log** (crash line → `file.c:line`, matched against the candidate's
predicted site) or the **MeasurementOracle** — never from the model's free-text
`report_confirmation.evidence`, which echoed the candidate's predicted site and
inflated the count. `exploit()` returns objective fields: `objective_confirmed`,
`ric_crash_site`, `ric_crash_matched`, `oracle_confirmed`, `objective_basis`,
`ric_runs`, plus `model_self_report` for comparison. The batch driver reads those.

## Recount of the 9 batch "confirmations" (opus-4-5, objective rule)
| cand | pattern | batch (evidence-text) | objective | basis / why |
|---|---|:---:|:---:|---|
| PB2-001 | dup-e2node | confirmed | **confirmed** | real crash reg_e2_nodes.c:143, site matched (known) |
| PC1-002 | DoS/unbounded | confirmed | **confirmed** | MeasurementOracle (objective non-crash) |
| PB2-002 | PB2 | confirmed | rejected | starter crashed reg_e2_nodes.c:143, not this candidate's site |
| PB2-006 | plugin-indication | confirmed | rejected | "plugin_ric.c:204" was echoed into evidence; real crashes were reg_e2_nodes.c:143 / assoc_rb_tree.c:457 |
| PD1-001..004 | forged-identity | confirmed | rejected | incidental map_ric_id.c:227 crash; the described bug is a SILENT authz bug → needs MINO, not CrashDetector |
| PD2-001 | missing-ownership | confirmed | rejected | same — incidental map_ric_id.c:227; silent authz → needs MINO |

## Honest bottom line
- **7 of 9 batch "confirmations" were over-counts** from evidence-text echo / incidental crashes.
- **Objective survivors: 2** — both at a KNOWN site (reg_e2_nodes.c:143) or DoS oracle.
- **New crash sites from patterns_v2: 0.** `plugin_ric.c:204` is a credible STATIC lead
  (real unchecked assert reachable from a malicious RAN node's RIC-INDICATION with an
  unregistered RAN function ID) but is NOT execution-confirmed — it needs the E2-indication harness.
- **The D-class (authorization) candidates are silent bugs** (CVE-37233 family): they do
  not crash, so they cannot be crash-confirmed; they belong to MINO (L4), confirming the
  design that the authz class needs the state oracle, not CrashDetector.

## Method note (refine loop)
Keep the iFinder agentic EA for PoC generation+iteration, but take the CONFIRMED verdict
ONLY from the RIC's own log (crash-site matched) or the MeasurementOracle — never the
model's self-report. This is the honest division: *agentic generation, oracle confirmation.*
