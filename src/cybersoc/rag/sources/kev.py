"""CISA Known Exploited Vulnerabilities (KEV) -> normalised CVE records.

KEV is used as the CVE corpus for two reasons: it is small and quickly
downloadable (unlike the NVD feeds, several gigabytes), and it only contains
vulnerabilities **known to be exploited**, which is exactly the subset a SOC
assistant must reason about. Each entry carries the CVE id, vendor/product,
the CWE mapping and CISA's remediation guidance.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SOURCE_TYPE = "cve"
CATALOG_VERSION = "cisa-kev"


def normalize_kev(path: str | Path) -> list[dict[str, Any]]:
    """Parse the CISA KEV JSON catalogue into normalised documents."""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    vulnerabilities = payload.get("vulnerabilities") or []
    if not isinstance(vulnerabilities, list):
        raise ValueError(f"{path}: unexpected KEV structure")

    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in vulnerabilities:
        if not isinstance(entry, dict):
            continue
        cve_id = (entry.get("cveID") or "").strip()
        if not cve_id or cve_id in seen:
            continue
        seen.add(cve_id)

        name = (entry.get("vulnerabilityName") or cve_id).strip()
        vendor = (entry.get("vendorProject") or "").strip()
        product = (entry.get("product") or "").strip()
        description = (entry.get("shortDescription") or "").strip()
        action = (entry.get("requiredAction") or "").strip()
        cwes = [str(cwe) for cwe in entry.get("cwes") or []]
        ransomware = (entry.get("knownRansomwareCampaignUse") or "").strip()
        date_added = (entry.get("dateAdded") or "").strip()

        lines = [f"{name} ({cve_id})"]
        if vendor or product:
            lines.append(f"Vendor/product: {vendor} {product}".strip())
        if cwes:
            lines.append(f"Weakness: {', '.join(cwes)}")
        if date_added:
            lines.append(f"Added to KEV: {date_added}")
        if ransomware:
            lines.append(f"Known ransomware use: {ransomware}")
        if description:
            lines.append(description)
        if action:
            lines.append(f"Required action: {action}")

        metadata: dict[str, Any] = {
            "source_type": SOURCE_TYPE,
            "source_id": cve_id,
            "name": name,
            "vendor": vendor,
            "product": product,
            "catalog": CATALOG_VERSION,
        }
        if cwes:
            metadata["cwes"] = ", ".join(cwes)
        if date_added:
            metadata["date_added"] = date_added
        if ransomware:
            metadata["ransomware"] = ransomware

        records.append(
            {
                "id": f"cve-{cve_id}",
                "title": name,
                "text": "\n".join(lines),
                "source_type": SOURCE_TYPE,
                **metadata,
            }
        )
    return records
