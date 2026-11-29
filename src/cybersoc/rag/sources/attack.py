"""MITRE ATT&CK Enterprise (STIX 2.1) -> normalised records.

Retained object types: techniques, groups (intrusion sets), software (malware and
tools) and campaigns. Each record becomes one document; the chunker then splits
long descriptions.

The STIX bundle is the official ``enterprise-attack.json`` published by MITRE.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SOURCE_TYPE = "mitre_attack"

OBJECT_TYPES = {
    "attack-pattern": "technique",
    "intrusion-set": "group",
    "malware": "malware",
    "tool": "tool",
    "campaign": "campaign",
}

ATTACK_SOURCES = {"mitre-attack", "mitre-mobile-attack", "mitre-ics-attack"}
KILL_CHAINS = ATTACK_SOURCES


def _external_id(obj: dict[str, Any]) -> str | None:
    for reference in obj.get("external_references") or []:
        if reference.get("source_name") in ATTACK_SOURCES:
            return reference.get("external_id")
    return None


def _tactics(obj: dict[str, Any]) -> list[str]:
    tactics = []
    for phase in obj.get("kill_chain_phases") or []:
        if phase.get("kill_chain_name") in KILL_CHAINS:
            name = phase.get("phase_name")
            if name:
                tactics.append(str(name).replace("-", " "))
    return tactics


def _aliases(obj: dict[str, Any]) -> list[str]:
    return [str(alias) for alias in obj.get("aliases") or [] if alias]


def _record(obj: dict[str, Any], kind: str) -> dict[str, Any] | None:
    name = (obj.get("name") or "").strip()
    description = (obj.get("description") or "").strip()
    if not name or not description:
        return None

    identifier = _external_id(obj) or str(obj.get("id") or "")
    if not identifier:
        return None

    tactics = _tactics(obj)
    aliases = _aliases(obj)
    detection = (obj.get("x_mitre_detection") or "").strip()

    lines = [f"{name} ({identifier}) — ATT&CK {kind}"]
    if tactics:
        lines.append(f"Tactics: {', '.join(tactics)}")
    if aliases:
        lines.append(f"Also known as: {', '.join(aliases)}")
    lines.append(description)
    if detection:
        lines.append(f"Detection: {detection}")

    metadata: dict[str, Any] = {
        "source_type": SOURCE_TYPE,
        "source_id": identifier,
        "attack_object_type": kind,
        "name": name,
    }
    for column in ("x_mitre_platforms", "x_mitre_data_sources", "x_mitre_permissions_required"):
        values = obj.get(column)
        if values:
            metadata[column.replace("x_mitre_", "")] = ", ".join(str(v) for v in values)
    if tactics:
        metadata["tactics"] = ", ".join(tactics)

    return {
        "id": f"attack-{identifier}",
        "title": name,
        "text": "\n".join(lines),
        "source_type": SOURCE_TYPE,
        **metadata,
    }


def normalize_attack(path: str | Path) -> list[dict[str, Any]]:
    """Parse an ATT&CK STIX bundle into normalised documents."""
    bundle = json.loads(Path(path).read_text(encoding="utf-8"))
    objects = bundle.get("objects") or []
    if not isinstance(objects, list):
        raise ValueError(f"{path}: not a STIX bundle (missing 'objects' list)")

    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        kind = OBJECT_TYPES.get(str(obj.get("type")))
        if kind is None:
            continue
        record = _record(obj, kind)
        if record is None or record["id"] in seen:
            continue
        seen.add(record["id"])
        records.append(record)
    return records
