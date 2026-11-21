"""Prompt builders for LLM-based PoC generation.

Modeled after iFinder's build_exploitation_prompt():
  - System prompt: tells the LLM its role and available tools
  - Turn-0 prompt: candidate + skeleton + attack spec + codec example
  - Attack spec derivation: maps pattern_id to what the LLM should generate

Architecture: the LLM returns ONLY the attack function (not the full program).
The caller fills the skeleton programmatically, keeping boilerplate intact.
"""

from __future__ import annotations

from ..testbed.poc_skeletons import (
    get_attack_spec,
    get_codec_example,
    get_protocol_path,
    get_skeleton,
)


def build_poc_generation_system_prompt() -> str:
    """System prompt for the PoC generation LLM session."""
    return """\
You are a code review assistant. You write C attack functions that exercise \
specific code paths in FlexRIC v2.0.0 (open-source Near-RT RIC, Debug build \
with assertions active) to verify whether documented input-validation gaps \
are reachable. This is for a graded university course security project on \
local software only.

You have read_file, grep, and glob_files tools to inspect the FlexRIC \
source code under the provided source directory.

IMPORTANT: Return ONLY the attack function and attack call — NOT the full \
program. The skeleton (SCTP, handshake, includes, main) is provided \
separately and will be combined programmatically. Returning the whole \
program will cause compilation failures.

Output format — return exactly TWO fenced blocks:

1. The attack function in a ```c block:
```c
static int attack_xyz(long xapp_id)
{
    // ... your code ...
    return send_pdu(&pdu);
}
```

2. The attack call in a ```call block (one line, using variables from main):
```call
attack_xyz(my_xapp_id);
```

Available variables in main() after handshake:
  - E42 path: my_xapp_id (long, assigned by RIC), sctp_fd (int)
  - E2 path: sctp_fd (int)
Available helpers: send_pdu(E2AP_PDU_t *), recv_response(buf, size), \
recv_pdu(), sctp_fd (global).

Rules:
  - Follow the codec example EXACTLY for ASN.1 struct initialization.
  - Use the same #include headers as the codec example (they are added \
automatically).
  - Do NOT include main(), SCTP connection, handshake, or helper functions.
  - Do NOT add #include lines — they are handled by the skeleton.
"""


def build_poc_generation_prompt(
    *,
    candidate_id: str,
    pattern_id: str,
    file_path: str,
    function_name: str,
    description: str,
    source_dir: str,
) -> str:
    """Build the Turn-0 prompt for PoC generation."""
    protocol_path = get_protocol_path(pattern_id)
    attack_spec = get_attack_spec(pattern_id)
    codec_example = get_codec_example(pattern_id)

    port = "36422" if protocol_path == "E42" else "36421"
    path_label = f"E42/xApp path (port {port})" if protocol_path == "E42" \
        else f"E2/RAN path (port {port})"

    main_vars = "my_xapp_id (long), sctp_fd (int)" if protocol_path == "E42" \
        else "sctp_fd (int)"

    prompt = f"""\
### CANDIDATE
candidate_id: {candidate_id}
pattern_id: {pattern_id}
target_file: {file_path}
target_function: {function_name}
description: {description[:800]}

### PROTOCOL PATH
{path_label}
Variables available after handshake: {main_vars}

### ATTACK SPECIFICATION
{attack_spec or 'No predefined spec. Derive the attack from the candidate description.'}
"""

    if codec_example:
        prompt += f"""
### ASN.1 CODEC EXAMPLE
Follow this pattern EXACTLY for constructing your attack message.
The #include headers from this example are added automatically.
```c
{codec_example}
```
"""

    prompt += f"""
### SOURCE DIRECTORY
FlexRIC source code is at: {source_dir}
Use read_file and grep to look up struct definitions if needed.

### TASK
Write ONLY the attack function and attack call.
Return the function in a ```c block and the call in a ```call block.
Do NOT return the full program, main(), SCTP code, or #include lines.
"""
    return prompt
