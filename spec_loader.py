"""Spec loader -- extracts relevant sections from O-RAN .docx specifications.

Reads the O-RAN WG3 (E2AP, E2SM-KPM) and WG11 (Security TR, SRCS)
specifications and indexes them by section heading so the Vetting Agent
can retrieve only the procedure text it needs.

Depends on python-docx (``pip install python-docx``).
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Optional

try:
    from docx import Document as DocxDocument  # type: ignore[import-untyped]
    from docx.table import Table as DocxTable  # type: ignore[import-untyped]
    HAS_DOCX = True
except ImportError:
    HAS_DOCX = False

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

# Resolve the specs/ directory relative to this file's parent (the project
# root) unless overridden by the SPEC_DIR environment variable.
_DEFAULT_SPEC_DIR = str(Path(__file__).resolve().parent.parent / "specs")

SPEC_FILES = {
    "e2ap": "O-RAN.WG3.E2AP-v02.03.docx",
    "kpm": "O-RAN.WG3.E2SM-KPM-v02.03.docx",
    "security_tr": "O-RAN.WG11.TR.Security-Near-RT-RIC-xApps.0-R005-v07.00.docx",
    "srcs": "O-RAN.WG11.TS.SRCS.0-R005-v16.00.docx",
}

# ---------------------------------------------------------------------------
# Entry-point -> procedure mapping
# ---------------------------------------------------------------------------

# Maps substring patterns found in candidate entry_point / function names to
# the E2AP procedure they belong to and relevant spec section keys.
# Order matters -- first match wins.
PROCEDURE_MAP: list[tuple[str, str, list[str]]] = [
    # E42 setup is FlexRIC-private; no O-RAN spec section
    ("e42_setup", "E42 Setup (FlexRIC-private)", []),
    ("e42_setup_request", "E42 Setup (FlexRIC-private)", []),
    # E2 setup
    ("e2_setup", "E2 Setup", ["e2ap:8.1"]),
    ("e2_setup_request", "E2 Setup", ["e2ap:8.1"]),
    ("e2_setup_response", "E2 Setup", ["e2ap:8.1"]),
    # Subscription delete (match before subscription_request)
    ("subscription_delete", "RIC Subscription Delete", ["e2ap:8.2.2"]),
    # Subscription request / response
    ("subscription_request", "RIC Subscription", ["e2ap:8.2.1"]),
    ("subscription_response", "RIC Subscription", ["e2ap:8.2.1"]),
    # RIC Indication
    ("indication", "RIC Indication", ["e2ap:8.2.3"]),
    ("ric_indication", "RIC Indication", ["e2ap:8.2.3"]),
    # Dispatch / fallback
    ("msg_handler", "General message dispatch", ["e2ap:8"]),
]

# Section heading patterns for the security specs that are always relevant.
SECURITY_SECTION_PATTERNS: list[tuple[str, str]] = [
    # WG11 Security TR -- input validation, access control
    ("security_tr", r"(?i)input\s*valid|access\s*control|authenti|authoriz"),
    # SRCS -- specific requirement IDs about API / interface security
    ("srcs", r"REQ-SEC-API|REQ-SEC-PROT|input\s*valid"),
]

# Maximum characters of spec text to include per candidate (~4000 tokens).
MAX_SPEC_CHARS = 12000


# ---------------------------------------------------------------------------
# Docx parsing helpers
# ---------------------------------------------------------------------------

def _table_to_text(table: "DocxTable") -> str:
    """Render a docx table as a simple pipe-delimited text block."""
    rows = []
    for row in table.rows:
        cells = [cell.text.strip().replace("\n", " ") for cell in row.cells]
        rows.append("| " + " | ".join(cells) + " |")
    return "\n".join(rows)


def _extract_sections(doc_path: str) -> dict[str, str]:
    """Parse a .docx and return {heading_text: section_body}.

    Headings are normalised to lower case with surrounding whitespace
    stripped.  The section body includes all paragraphs and tables until
    the next heading of equal or higher level.
    """
    if not HAS_DOCX:
        logger.warning("python-docx not installed; spec loading disabled")
        return {}

    path = Path(doc_path)
    if not path.exists():
        logger.warning("Spec file not found: %s", doc_path)
        return {}

    doc = DocxDocument(doc_path)
    sections: dict[str, str] = {}
    current_heading: str | None = None
    current_level: int = 0
    current_body: list[str] = []

    def _flush() -> None:
        nonlocal current_heading, current_body
        if current_heading is not None:
            body_text = "\n".join(current_body).strip()
            if body_text:
                sections[current_heading] = body_text
        current_body = []

    for element in doc.element.body:
        tag = element.tag.split("}")[-1]  # strip namespace

        if tag == "tbl":
            # Table element -- render to text
            try:
                tbl = DocxTable(element, doc)
                current_body.append(_table_to_text(tbl))
            except Exception:
                pass
            continue

        if tag != "p":
            continue

        # It's a paragraph -- check its style
        para_xml = element
        # Get the style name
        style_name = ""
        pPr = para_xml.find("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}pPr")
        if pPr is not None:
            pStyle = pPr.find("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}pStyle")
            if pStyle is not None:
                style_name = pStyle.get(
                    "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}val", ""
                )

        # Get the paragraph text
        text_parts = []
        for node in para_xml.iter():
            if node.tag.endswith("}t"):
                if node.text:
                    text_parts.append(node.text)
        text = "".join(text_parts).strip()

        if not text:
            continue

        # Check if this is a heading
        is_heading = False
        heading_level = 0
        if style_name:
            # Match Heading1, Heading2, ... or heading 1, heading 2, ...
            m = re.match(r"(?i)heading\s*(\d+)", style_name)
            if m:
                is_heading = True
                heading_level = int(m.group(1))

        if is_heading:
            _flush()
            current_heading = text.strip()
            current_level = heading_level
        else:
            current_body.append(text)

    _flush()
    return sections


# ---------------------------------------------------------------------------
# Spec index (lazy singleton)
# ---------------------------------------------------------------------------

class _SpecIndex:
    """Holds the parsed spec sections, loaded once on first use."""

    def __init__(self) -> None:
        self._loaded = False
        # {spec_key: {heading: body}}
        self._sections: dict[str, dict[str, str]] = {}
        self._spec_dir: str = ""

    def _ensure_loaded(self, spec_dir: str | None = None) -> None:
        """Load and index all spec files (idempotent)."""
        resolved_dir = spec_dir or os.environ.get("SPEC_DIR", _DEFAULT_SPEC_DIR)
        if self._loaded and self._spec_dir == resolved_dir:
            return
        self._spec_dir = resolved_dir
        self._sections = {}
        for key, filename in SPEC_FILES.items():
            fpath = os.path.join(resolved_dir, filename)
            logger.info("Loading spec: %s -> %s", key, fpath)
            self._sections[key] = _extract_sections(fpath)
            logger.info("  -> %d sections", len(self._sections[key]))
        self._loaded = True

    def get_section_by_number(
        self, spec_key: str, section_prefix: str
    ) -> str:
        """Return text of all headings whose numbering starts with *section_prefix*.

        For example, ``get_section_by_number("e2ap", "8.2.1")`` returns the
        concatenation of all headings that start with ``8.2.1`` (including
        ``8.2.1.1``, ``8.2.1.2``, etc.).
        """
        sections = self._sections.get(spec_key, {})
        hits: list[str] = []
        total_len = 0
        for heading, body in sections.items():
            # The heading often starts with the section number
            # e.g. "8.2.1 RIC Subscription" or "8.2.1.1 Successful Operation"
            stripped = heading.lstrip()
            if stripped.startswith(section_prefix):
                chunk = f"### {heading}\n{body}"
                if total_len + len(chunk) > MAX_SPEC_CHARS:
                    remaining = MAX_SPEC_CHARS - total_len
                    if remaining > 200:
                        hits.append(chunk[:remaining] + "\n[... truncated ...]")
                    break
                hits.append(chunk)
                total_len += len(chunk)
        return "\n\n".join(hits)

    def search_sections(
        self, spec_key: str, pattern: str, max_chars: int = 4000
    ) -> str:
        """Return sections whose heading or body matches *pattern* (regex)."""
        sections = self._sections.get(spec_key, {})
        hits: list[str] = []
        total_len = 0
        regex = re.compile(pattern)
        for heading, body in sections.items():
            if regex.search(heading) or regex.search(body):
                chunk = f"### {heading}\n{body}"
                if total_len + len(chunk) > max_chars:
                    remaining = max_chars - total_len
                    if remaining > 200:
                        hits.append(chunk[:remaining] + "\n[... truncated ...]")
                    break
                hits.append(chunk)
                total_len += len(chunk)
        return "\n\n".join(hits)

    def loaded_stats(self) -> dict[str, int]:
        """Return {spec_key: section_count} for diagnostics."""
        return {k: len(v) for k, v in self._sections.items()}


# Module-level singleton
_index = _SpecIndex()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def load_specs(spec_dir: str | None = None) -> None:
    """Pre-load all spec files.  Safe to call multiple times."""
    _index._ensure_loaded(spec_dir)


def get_procedure_name(entry_point: str) -> tuple[str, list[str]]:
    """Map a candidate entry_point to its O-RAN procedure and spec section keys.

    Returns:
        (procedure_name, list_of_section_keys)
        where each section_key is ``"spec_key:section_number"``.
    """
    ep_lower = entry_point.lower()
    for pattern, proc_name, section_keys in PROCEDURE_MAP:
        if pattern in ep_lower:
            return proc_name, section_keys
    return "Unknown procedure", []


def get_spec_sections(
    entry_point: str,
    spec_dir: str | None = None,
) -> str:
    """Return the spec text relevant to a candidate's entry_point.

    This is the main function called by the Vetting Agent.  It:
    1. Identifies the O-RAN procedure for the entry point.
    2. Extracts the matching E2AP / E2SM sections.
    3. Appends relevant WG11 security requirements.
    4. Keeps the total text under MAX_SPEC_CHARS.

    Returns:
        A formatted string ready to paste into an LLM prompt, or an
        empty string if specs are unavailable.
    """
    if not HAS_DOCX:
        return (
            "[Spec cross-check unavailable: python-docx not installed. "
            "Install with: pip install python-docx]"
        )

    _index._ensure_loaded(spec_dir)

    procedure_name, section_keys = get_procedure_name(entry_point)
    parts: list[str] = []
    remaining = MAX_SPEC_CHARS

    # Header
    header = f"## O-RAN Specification Reference: {procedure_name}\n"
    parts.append(header)
    remaining -= len(header)

    # E42 notice
    if not section_keys:
        notice = (
            "NOTE: The E42 interface is FlexRIC-private and does NOT appear "
            "in any O-RAN specification.  There is no normative requirement "
            "to validate against.  Evaluate this candidate based on secure "
            "coding practices and the FlexRIC implementation alone.\n"
        )
        parts.append(notice)
        remaining -= len(notice)

    # E2AP / procedure sections
    for sk in section_keys:
        spec_key, section_num = sk.split(":", 1)
        budget = min(remaining, 8000)
        text = _index.get_section_by_number(spec_key, section_num)
        if text:
            label = f"\n### E2AP Specification -- Section {section_num}\n"
            parts.append(label)
            remaining -= len(label)
            if len(text) > budget:
                text = text[:budget] + "\n[... truncated ...]"
            parts.append(text)
            remaining -= len(text)

    # Security requirements (always include if we have budget)
    if remaining > 500:
        sec_parts: list[str] = []
        sec_len = 0
        sec_budget = min(remaining, 4000)
        for spec_key, pattern in SECURITY_SECTION_PATTERNS:
            text = _index.search_sections(
                spec_key, pattern, max_chars=sec_budget - sec_len
            )
            if text:
                sec_parts.append(text)
                sec_len += len(text)
                if sec_len >= sec_budget:
                    break
        if sec_parts:
            parts.append("\n### WG11 Security Requirements\n")
            parts.append("\n\n".join(sec_parts))

    result = "\n".join(parts).strip()
    if not result or result == header.strip():
        return ""
    return result


def spec_stats(spec_dir: str | None = None) -> dict[str, int]:
    """Return the number of indexed sections per spec (for diagnostics)."""
    _index._ensure_loaded(spec_dir)
    return _index.loaded_stats()
