"""Local threat-intelligence reports -> normalised records.

The team has not settled on a CTI feed yet (see the open question in the week 1
notes), so this connector is deliberately source-agnostic: every ``.md`` or
``.txt`` file dropped in ``data/raw/cti/`` becomes one document. The report
title is taken from the first Markdown heading, or from the file name.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

SOURCE_TYPE = "cti"
SUPPORTED_SUFFIXES = {".md", ".txt"}

_HEADING = re.compile(r"^#\s+(.+)$", re.MULTILINE)


def _title(text: str, fallback: str) -> str:
    match = _HEADING.search(text)
    return match.group(1).strip() if match else fallback


def normalize_cti(path: str | Path) -> list[dict[str, Any]]:
    """Parse a directory of local reports (``.md`` / ``.txt``) into documents."""
    root = Path(path)
    if root.is_file():
        files = [root] if root.suffix.lower() in SUPPORTED_SUFFIXES else []
    else:
        files = sorted(
            item for item in root.rglob("*") if item.suffix.lower() in SUPPORTED_SUFFIXES
        )

    records: list[dict[str, Any]] = []
    for file in files:
        text = file.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            continue
        title = _title(text, file.stem.replace("_", " ").replace("-", " "))
        records.append(
            {
                "id": f"cti-{file.stem}",
                "title": title,
                "text": f"{title}\n\n{text}" if title not in text else text,
                "source_type": SOURCE_TYPE,
                "source_id": file.stem,
                "source_file": file.name,
            }
        )
    return records
