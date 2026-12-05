"""MITRE CWE catalogue (XML, distributed as a zip) -> normalised records.

The zip published by MITRE contains a single XML file (``cwec_v5.x.xml``). For
each weakness we keep the description, the extended description, the common
consequences and the potential mitigations: those are the passages a SOC analyst
needs when a CVE is mapped to a weakness class.

The XML namespace changes between catalogue versions (``cwe-7``, ``cwe-8``, ...),
so every lookup is done on the *local* tag name.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

SOURCE_TYPE = "cwe"


def _local(tag: str) -> str:
    """Local part of a possibly namespaced tag: ``{ns}Description`` -> ``Description``."""
    return tag.rsplit("}", 1)[-1]


def _xml_root(path: Path) -> ElementTree.Element:
    """Return the XML root, transparently unzipping the MITRE archive."""
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            members = [name for name in archive.namelist() if name.lower().endswith(".xml")]
            if not members:
                raise ValueError(f"{path}: no XML file inside the archive")
            payload = archive.read(members[0])
        return ElementTree.parse(io.BytesIO(payload)).getroot()
    return ElementTree.parse(path).getroot()


def _text(element: ElementTree.Element | None) -> str:
    if element is None:
        return ""
    return " ".join("".join(element.itertext()).split())


def _first(element: ElementTree.Element, name: str) -> ElementTree.Element | None:
    for child in element:
        if _local(child.tag) == name:
            return child
    return None


def _collect(element: ElementTree.Element, container: str, item: str) -> list[str]:
    """Collect the text of every ``item`` element found under ``container``."""
    node = _first(element, container)
    if node is None:
        return []
    values: list[str] = []
    for candidate in node.iter():
        if _local(candidate.tag) == item:
            value = _text(candidate)
            if value and value not in values:
                values.append(value)
    return values


def normalize_cwe(path: str | Path) -> list[dict[str, Any]]:
    """Parse the CWE XML catalogue into normalised documents."""
    root = _xml_root(Path(path))

    records: list[dict[str, Any]] = []
    for weakness in root.iter():
        if _local(weakness.tag) != "Weakness":
            continue

        identifier = weakness.get("ID")
        name = (weakness.get("Name") or "").strip()
        if not identifier or not name:
            continue

        description = _text(_first(weakness, "Description"))
        extended = _text(_first(weakness, "Extended_Description"))
        consequences = _collect(weakness, "Common_Consequences", "Description")
        mitigations = _collect(weakness, "Potential_Mitigations", "Description")

        related_node = _first(weakness, "Related_Weaknesses")
        related = []
        if related_node is not None:
            related = [
                child.get("CWE_ID")
                for child in related_node
                if _local(child.tag) == "Related_Weakness" and child.get("CWE_ID")
            ]

        if not description and not extended:
            continue

        lines = [f"CWE-{identifier}: {name} ({weakness.get('Abstraction') or 'weakness'})"]
        if description:
            lines.append(description)
        if extended and extended != description:
            lines.append(extended)
        if consequences:
            lines.append("Common consequences: " + " ".join(consequences))
        if mitigations:
            lines.append("Potential mitigations: " + " ".join(mitigations))
        if related:
            lines.append("Related weaknesses: " + ", ".join(f"CWE-{r}" for r in related[:15]))

        metadata: dict[str, Any] = {
            "source_type": SOURCE_TYPE,
            "source_id": f"CWE-{identifier}",
            "name": name,
            "abstraction": weakness.get("Abstraction") or "",
        }
        if related:
            metadata["related_weaknesses"] = ", ".join(f"CWE-{r}" for r in related[:15])

        records.append(
            {
                "id": f"cwe-{identifier}",
                "title": name,
                "text": "\n".join(lines),
                "source_type": SOURCE_TYPE,
                **metadata,
            }
        )
    return records
