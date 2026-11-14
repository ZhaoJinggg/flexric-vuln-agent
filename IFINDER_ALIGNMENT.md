# iFinder Artifact Alignment Report

Date: 2026-11-14

## 1. What We Found in iFinder's Artifact

The iFinder source code is published at https://github.com/LinZiyuu/iFinder
under the PolyForm Noncommercial 1.0.0 license (src/, scripts/, pattern/,
procedure/, schema/, scope/, dataset/).

### Repository Structure

```
pattern/         6 pattern JSON files (PA1, PA2, PB1, PB2, PB3, PC1)
procedure/       Per-protocol procedure definitions (pfcp/, gtpc/)
schema/          Protocol message schemas and IE catalogs (generated/)
scope/           Per-target scope definitions (scan dirs, protocol, version)
src/ifinder/     Python package:
  agents/          discovery.py, vetting.py, exploitation.py, oracle.py
  prompts.py       All system prompts and prompt-builder functions
  pipeline.py      DA -> VA -> EA orchestration
  client.py        Claude SDK wrapper (tool sets, run_single_turn, MultiTurnSession)
  config.py        Constants, paths, loaders
  models.py        Pydantic data models
  testbed.py       Docker-compose testbed driver
  cli.py           CLI entry point
```

### iFinder's Six Patterns

| ID  | Name              | Validation Class | Our Equivalent          |
|-----|-------------------|------------------|-------------------------|
| PA1 | Malformed Field   | syntactic        | (partially in absent_field) |
| PA2 | Absent Field      | syntactic        | absent_field            |
| PB1 | Invalid Value     | semantic         | (partially in unchecked_reference) |
| PB2 | Invalid State     | semantic         | (no direct equivalent)  |
| PB3 | Invalid Reference | semantic         | unchecked_reference     |
| PC1 | Resource Exhaustion| resource        | unbounded_allocation    |

Our patterns `missing_identity_validation`, `missing_ownership_check`, and
`residual_state` are RIC-specific extensions that do not have direct iFinder
equivalents. This is intentional: iFinder targets 5G core PFCP/GTP-C
protocols where identity is implicit in the transport session, while the RIC
has an explicit xApp identity model (E42) that creates additional attack
surface.

### iFinder's Pattern Structure

Each pattern JSON contains:
- `pattern_id`, `pattern_name`, `validation_class`
- `element`: what is checked
- `dangerous_operation`: what the code does unsafely
- `missing_validation`: what check is absent
- `security_impact`: consequence of exploitation
- `pattern_description`: detailed explanation

Our `patterns.yaml` follows the same triple structure (`element`,
`dangerous_operation`, `missing_validation`) and adds `examples` with CVE
references. The field names differ slightly (`id` vs `pattern_id`, `name` vs
`pattern_name`) but the semantics match.

### iFinder's Agent Pipeline

**Discovery Agent (DA)**:
- Tools: Grep, Glob, Read (read-only), Bash (for orientation), plus
  two MCP report tools (`report_candidate`, `report_coverage`)
- Method: Backward analysis from dangerous operations (sinks) to message
  handlers (sources), checking whether validation is missing along the path
- Coverage: Receives a coverage map (message x IE audit space) derived from
  the protocol schema; must audit every message and IE, favoring recall
- Output: `iTrueCandidate` with structured fields including `vulnerable_site`,
  `trigger_message`, `trigger_ie`, `ie_field`, `call_chain`, `data_flow`,
  `missing_validation`, `network_function`
- Reporting: Through MCP tool calls with Pydantic validation (rejected
  candidates are re-submitted)

**Vetting Agent (VA)**:
- Tools: Read-only (Grep, Glob, Read)
- Method: Cross-checks each candidate against procedure definitions,
  checking BOTH request and response handlers of prerequisite messages
- Input: Candidate + procedure JSON (message flows, dependency procedures,
  mandatory IEs) + target codebase
- Output: `VettingDecision` with verdict (FEASIBLE/INFEASIBLE), procedure,
  `prerequisite_handlers_checked` (message, handler, file,
  validation_found, detail), ordered `prerequisite_messages`
- Default: Recall-oriented -- parsing failures default to FEASIBLE

**Exploitation Agent (EA)**:
- Tools: Read, Write, Edit, Bash, Grep, Glob (read + write + execute)
- Method: Writes a Go PoC, builds it, resets testbed, runs PoC, checks
  for crash or behavioral signal
- Refinement: MultiTurnSession with up to 5 iterations; each attempt
  resets the target NF, runs the PoC, and analyzes logs
- Two-layer confirmation:
  1. Crash regex detection (SIGABRT, SIGSEGV, assertion failure)
  2. LogJudge oracle (tool-less, single-turn LLM that classifies
     non-crash signals as audit/behavior/state/none)
- Oracle safety: Refuses to confirm without a quoted evidence log line

**Oracle (LogJudge)**:
- Separate single-turn agent with NO tools
- Judges only from log text provided in the prompt
- Returns: confirmed (bool), signal_type, evidence (quoted log line),
  reasoning
- Conservative: prefers `confirmed: false` when ambiguous

### iFinder's Knowledge Base

- **Procedure definitions**: Per-protocol JSON files describing message
  flows with sequence numbers, sender/receiver, mandatory IEs, and
  dependency procedures (e.g., PFCP_Session_Establishment depends on
  PFCP_Association_Setup)
- **Message schemas**: Generated JSON catalogs mapping messages to their
  top-level IEs, used to build the coverage map
- **Scope definitions**: Per-target JSON specifying the codebase path,
  version, scan directories, and protocol

## 2. What Matches vs. What Differs

### Matches (no changes needed)

1. **Three-stage pipeline**: DA -> VA -> EA matches iFinder exactly.
2. **Pattern triple structure**: Our `<element, dangerous_operation,
   missing_validation>` matches iFinder's core pattern format.
3. **Tool-use loop**: Our `_run_tool_loop` with read_file, grep, glob_files
   matches iFinder's use of Grep, Glob, Read tools.
4. **Backward analysis direction**: Both trace from dangerous operations
   (sinks) backward to message handlers (sources).
5. **Recall-over-precision philosophy**: iFinder explicitly favors recall
   in DA and defaults to FEASIBLE in VA on parsing failure; our updated
   prompts now match this.

### Differences We Aligned

| Area | Before | After (aligned) |
|------|--------|-----------------|
| DA: Coverage tracking | No mention of coverage | Prompt now requires auditing every entry point; skipped entry points must be noted |
| DA: Output fields | Basic fields only | Added `trigger_message`, `trigger_ie`, `vulnerable_site`, `call_chain`, `data_flow`, `network_function` |
| DA: Recall emphasis | "Be thorough but precise" | "Favor recall over precision -- the Vetting Agent will filter false positives" |
| VA: Prerequisite checking | "Expand context" (vague) | Explicitly check BOTH request and response handlers of prerequisite messages |
| VA: Dependency chain | Mentioned E2/E42 Setup | Explicit dependency resolution: walk the chain, collect ALL prerequisite messages |
| VA: Default verdict | "Be conservative" (precision-oriented) | Recall-oriented: default to FEASIBLE when ambiguous |
| VA: Output fields | Basic feasible/rationale | Added `verdict`, `procedure`, `prerequisite_handlers_checked`, `prerequisite_messages`, `rejection_reason` |
| EA: Code reading | No instruction to read code first | Explicit step 1: read the vulnerable code path before generating PoC |
| EA: Prerequisite messages | Not mentioned | Explicit prerequisite message sequence with dynamic value reuse |
| EA: Two-layer confirmation | Single "predict observable effect" | Layer 1 (crash regex) + Layer 2 (behavioral/state-change detection) |
| EA: Refinement guidance | "analyze logs and suggest refinements" | Structured refinement: diagnose failure, read additional code, generate refined PoC |
| EA: Output fields | Basic poc_steps/verdict | Added `prerequisite_messages`, `trigger_message`, `manipulated_field`, `log_patterns`, `confirmation_method` detail |

### Differences We Intentionally Kept

| Area | iFinder | Our Pipeline | Reason |
|------|---------|-------------|--------|
| Target protocol | PFCP (N4), GTP-C (S11/S5) | E2AP, E42 (SCTP) | Different target: RIC vs 5G core |
| PoC language | Go (go-pfcp, go-gtp libraries) | SCTP message sequence descriptions | RIC uses E2AP over SCTP; no standard Go library exists for E2AP |
| Procedure definitions | JSON files per protocol | Hardcoded O-RAN procedure context | E2AP has fewer procedures; procedure JSON would be over-engineering |
| Schema/IE catalog | Generated from 3GPP specs | Manual entry_points.yaml | E2AP IEs are derived from O-RAN WG3 spec, not 3GPP |
| Report tool (MCP) | Pydantic-validated `report_candidate` | JSON parsing from text | Simpler for a course project; MCP reporting is an optimization |
| Oracle agent | Separate LogJudge with strict evidence requirement | Integrated in EA prompt | Adding a 4th agent is outside scope; EA prompt now includes two-layer confirmation logic |
| Testbed driver | Docker-compose with NF endpoint discovery | Placeholder testbed | Docker testbed for FlexRIC is a separate deliverable |
| RIC-specific patterns | N/A | missing_identity_validation, missing_ownership_check, residual_state | RIC has explicit xApp identity model absent in 5G core |
| Spec cross-checking | Code-only (VA reads the codebase) | Code + O-RAN spec excerpts (WG3/WG11) | RIC has public O-RAN specs; using them strengthens vetting |

## 3. What We Changed and Why

### Discovery Agent (`discovery.py`)

**System prompt rewritten** to align with iFinder's DA methodology:

- **Coverage requirement**: Added explicit instruction to audit every entry
  point in the list and note any skipped entries. iFinder's DA receives a
  coverage map and must cover every message x IE combination. Our adaptation
  requires covering every entry point since we don't have a generated
  schema/IE catalog.

- **Backward analysis clarified**: Made the sink-to-source direction
  explicit ("trace backward from dangerous operations to message handlers")
  and added the concept of data flow tracing (how the attacker-controlled
  value reaches the dangerous operation).

- **Output fields expanded**: Added `trigger_message`, `trigger_ie`,
  `vulnerable_site`, `call_chain`, `data_flow`, and `network_function` to
  match iFinder's `iTrueCandidate` model. These provide the Vetting Agent
  with richer context.

- **Recall emphasis**: Changed from "Be thorough but precise" to explicit
  recall-over-precision guidance, matching iFinder's philosophy of favoring
  recall at the DA stage and filtering at VA.

### Vetting Agent (`vetting.py`)

**System prompt rewritten** to align with iFinder's VA methodology:

- **Both-directions checking**: Added explicit instruction to check BOTH
  request and response handlers for each prerequisite message. iFinder's
  VA implementation specifically does this -- the validation may sit in
  either direction.

- **Dependency chain resolution**: Made prerequisite procedure resolution
  explicit with the E2 Setup -> E42 Setup -> Subscription chain. iFinder
  uses `dependency_procedures` from its procedure JSON; we encode this
  knowledge directly in the prompt since E2AP has a simpler procedure graph.

- **Recall-oriented default**: Changed from "Be conservative" (which
  implied precision-first) to explicitly recall-oriented defaults matching
  iFinder's VA, which marks candidates as FEASIBLE when parsing fails or
  evidence is ambiguous.

- **Output fields expanded**: Added `verdict`, `procedure`,
  `prerequisite_handlers_checked`, `prerequisite_messages`, and
  `rejection_reason` to match iFinder's `VettingDecision` model.

- **Preserved spec integration**: Kept the O-RAN spec cross-checking that
  was already integrated (spec_loader, WG3/WG11 excerpts). This is an
  enhancement over iFinder, which does code-only vetting.

### Exploitation Agent (`exploitation.py`)

**System prompt rewritten** to align with iFinder's EA methodology:

- **Read code first**: Added explicit step to read the vulnerable code path
  before generating a PoC. iFinder's EA has access to the target codebase
  and reads the codec/handler code to understand the exact mechanism.

- **Prerequisite message sequence**: Added explicit guidance on establishing
  prerequisite state (E2 Setup, E42 Setup) before sending the trigger, and
  reusing dynamic values from responses. iFinder's EA sends prerequisite
  messages and captures session/transaction IDs for the trigger.

- **Two-layer confirmation**: Added Layer 1 (crash regex patterns like
  SIGABRT, SIGSEGV, assertion failure) and Layer 2 (behavioral/state-change
  detection) matching iFinder's crash-regex + LogJudge oracle approach.

- **Structured refinement**: Added detailed refinement guidance: diagnose
  the specific failure reason, read additional source code, and generate
  a targeted fix. iFinder's EA uses a MultiTurnSession with up to 5
  refinement iterations.

- **Output fields expanded**: Added `prerequisite_messages`,
  `trigger_message`, `manipulated_field`, `log_patterns`, and structured
  `confirmation_method` to match iFinder's `ExploitationResult` model.

## 4. What We Intentionally Kept Different (RIC Adaptations)

### Protocol Adaptation (E2AP/E42 vs. PFCP/GTP-C)

iFinder targets the 5G core network's PFCP (N4) and GTP-C (S11/S5/S8)
interfaces. These are UDP-based protocols between network functions
(SMF<->UPF, SGW<->PGW). Our pipeline targets the O-RAN Near-RT RIC's
E2AP and E42 interfaces, which are SCTP-based protocols between the RIC,
E2 nodes (gNBs), and xApps.

Key differences:
- E2AP uses ASN.1 encoding (not TLV like PFCP)
- E42 is a FlexRIC-private extension with no public standard
- The RIC has an explicit xApp identity model via E42 Setup
- SCTP provides message boundaries that UDP does not

### RIC-Specific Patterns

Our three additional patterns (`missing_identity_validation`,
`missing_ownership_check`, `residual_state`) have no iFinder equivalents
because the 5G core protocols they study have different trust assumptions.
In PFCP, the SMF and UPF trust each other's identity based on the transport
session. In the RIC, xApps assert their own identity in E42 messages, and
the RIC must validate these assertions -- creating attack surface that does
not exist in the 5G core.

### Spec Integration

iFinder's VA performs code-only cross-checking. Our VA additionally uses
O-RAN spec excerpts (WG3 E2AP specification, WG11 security requirements)
to determine whether a missing validation violates a normative requirement.
This strengthens the vetting rationale and supports the academic argument
that these are specification-level vulnerabilities, not just implementation
bugs.

### PoC Format

iFinder generates executable Go PoCs using protocol libraries (go-pfcp,
go-gtp). We describe PoCs as SCTP message sequences because:
1. No standard Go/Python library exists for E2AP message construction
2. Our testbed integration uses custom C test harnesses
3. The SCTP message sequence format is sufficient for manual reproduction
   and for driving the testbed harness

When testbed integration is complete, the EA prompt can be updated to
generate C or Python test harnesses using the FlexRIC E2AP codec directly.
