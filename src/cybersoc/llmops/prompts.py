"""Versioned prompt registry (week 7).

Before this module the RAG system prompt was a Python constant: editing it left
no trace, and two runs could differ with no way to tell why. Prompts now live in
``prompts/<name>_v<version>.md`` with a small front matter, so they are:

* **versioned**: a version number is part of the file name and of the front
  matter, and both must agree;
* **fingerprinted**: the body is hashed (SHA-256), which is what gets logged to
  MLflow — a hash changes if a single character changes;
* **reviewable**: a prompt change is a diff in a pull request, not a silent edit.

The loader never rewrites a prompt: choosing "latest" is the caller's decision.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: Repository root (``src/cybersoc/llmops/prompts.py`` -> ``parents[3]``).
PROJECT_ROOT = Path(__file__).resolve().parents[3]

#: Default directory holding the prompt files.
PROMPTS_DIR = PROJECT_ROOT / "prompts"

_FILE_RE = re.compile(r"^(?P<name>[a-z0-9_]+)_v(?P<version>\d+)\.md$")
_FRONT_RE = re.compile(r"^---\s*\n(?P<meta>.*?)\n---\s*\n?(?P<body>.*)$", re.S)

#: Keys required in the front matter.
REQUIRED_KEYS = ("name", "version")


@dataclass(frozen=True)
class Prompt:
    """One immutable version of one prompt."""

    name: str
    version: int
    text: str
    sha256: str
    description: str = ""
    path: str = ""

    @property
    def label(self) -> str:
        """Short identifier used in logs and reports, e.g. ``rag_answer@v1``."""
        return f"{self.name}@v{self.version}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "label": self.label,
            "sha256": self.sha256,
            "description": self.description,
            "path": self.path,
        }


def _parse_file(path: Path) -> Prompt:
    """Parse one prompt file, raising ``ValueError`` on any inconsistency."""
    raw = path.read_text(encoding="utf-8")
    match = _FRONT_RE.match(raw)
    if not match:
        raise ValueError(f"{path.name}: missing '---' front matter")

    meta: dict[str, str] = {}
    for line in match.group("meta").splitlines():
        if not line.strip():
            continue
        if ":" not in line:
            raise ValueError(f"{path.name}: front matter line has no ':' -> {line!r}")
        key, value = line.split(":", 1)
        meta[key.strip()] = value.strip()

    missing = [key for key in REQUIRED_KEYS if key not in meta]
    if missing:
        raise ValueError(f"{path.name}: missing front matter keys {missing}")

    file_match = _FILE_RE.match(path.name)
    if not file_match:
        raise ValueError(f"{path.name}: expected <name>_v<version>.md")

    name = meta["name"]
    try:
        version = int(meta["version"])
    except ValueError as exc:
        raise ValueError(f"{path.name}: version must be an integer") from exc

    if name != file_match.group("name") or version != int(file_match.group("version")):
        raise ValueError(
            f"{path.name}: front matter ({name}@v{version}) "
            f"does not match the file name"
        )

    body = match.group("body").strip()
    if not body:
        raise ValueError(f"{path.name}: empty prompt body")

    return Prompt(
        name=name,
        version=version,
        text=body,
        sha256=hashlib.sha256(body.encode("utf-8")).hexdigest(),
        description=meta.get("description", ""),
        path=str(path),
    )


def available_versions(name: str, directory: Path | None = None) -> list[int]:
    """Return the sorted versions of ``name`` present on disk."""
    root = directory or PROMPTS_DIR
    versions = [
        int(match.group("version"))
        for path in sorted(root.glob(f"{name}_v*.md"))
        if (match := _FILE_RE.match(path.name))
    ]
    if not versions:
        raise FileNotFoundError(f"no prompt named {name!r} in {root}")
    return sorted(versions)


def load_prompt(
    name: str, version: int | None = None, directory: Path | None = None
) -> Prompt:
    """Load a prompt by name, latest version unless ``version`` is given.

    Args:
        name: Prompt name, e.g. ``rag_answer``.
        version: Explicit version to load; ``None`` selects the highest one.
        directory: Override the prompt directory (tests, experiments).

    Raises:
        FileNotFoundError: no prompt with that name exists.
        ValueError: the requested version does not exist, or the file is invalid.
    """
    root = directory or PROMPTS_DIR
    versions = available_versions(name, root)
    if version is None:
        version = versions[-1]
    if version not in versions:
        raise ValueError(
            f"prompt {name!r} has no version {version} "
            f"(available: {', '.join(map(str, versions))})"
        )
    return _parse_file(root / f"{name}_v{version}.md")


def list_prompts(directory: Path | None = None) -> list[Prompt]:
    """Return the latest version of every prompt, sorted by name."""
    root = directory or PROMPTS_DIR
    names = sorted(
        {match.group("name") for path in root.glob("*.md") if (match := _FILE_RE.match(path.name))}
    )
    return [load_prompt(name, directory=root) for name in names]


def fingerprint(text: str) -> str:
    """SHA-256 of a prompt body, for prompts that still live in Python code."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
