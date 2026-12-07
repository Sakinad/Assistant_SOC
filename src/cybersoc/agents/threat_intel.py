"""Threat Intelligence agent (week 8, complement): the 6th agent of the workflow.

The specification lists six agents: Triage, Investigation, RAG, Knowledge Graph,
**Threat Intelligence** and Response. The five others are on ``main``; this module
adds the missing one.

What it adds that the KG agent does not: the KG agent reads *our* graph (what
happened on our hosts), while this agent reads *external* knowledge about the
identifiers found in the alert - is this CVE exploited in the wild (CISA KEV),
and which threat actors are known to use this technique (MITRE ATT&CK STIX)?

Security design, identical to the KG agent:

* the agent never runs a query built from the alert; it can only call the two
  named, read-only lookups of :class:`ThreatIntelClient`, with ids validated by
  regex before the call;
* evidence text is assembled by this code from ids, names, dates and counters
  returned by the datasets. Free-text fields (KEV ``shortDescription``,
  ``requiredAction``) are **never** copied into a prompt: they are third-party
  text and a poisoning vector (see ``docs/week8_securite_rag.md``).

Data sources, both already downloaded in week 2 and never shipped in Git:

* ``data/raw/kev/known_exploited_vulnerabilities.json`` (CISA KEV, 1 808 entries)
* ``data/raw/attack/enterprise-attack.json`` (ATT&CK STIX)

Insertion point in the LangGraph workflow (file owned by Chayma, therefore not
modified here)::

    from cybersoc.agents.threat_intel import LocalThreatIntelClient, make_threat_intel_node
    builder.add_node("threat_intel", make_threat_intel_node(LocalThreatIntelClient()))
    builder.add_edge("kg", "threat_intel")   # after KG, before risk
"""

from __future__ import annotations

import json
import re
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from cybersoc.agents.investigation import sanitize
from cybersoc.agents.schemas import AgentOutput, Alert, Evidence
from cybersoc.agents.state import SOCState

_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_KEV_PATH = _ROOT / "data" / "raw" / "kev" / "known_exploited_vulnerabilities.json"
DEFAULT_ATTACK_PATH = _ROOT / "data" / "raw" / "attack" / "enterprise-attack.json"

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
ATTACK_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_ATTACK_STRICT = re.compile(r"^T\d{4}(?:\.\d{3}){0,2}$")


def _text(value: Any, limit: int = 120) -> str:
    """Collapse and truncate one field before it reaches a prompt."""
    return sanitize(str(value if value is not None else ""), limit).strip()


@dataclass(frozen=True)
class KevEntry:
    """One CISA KEV record, reduced to the fields the agent is allowed to use."""

    cve_id: str
    vendor: str = ""
    product: str = ""
    name: str = ""
    date_added: str = ""
    due_date: str = ""
    ransomware: str = ""


@dataclass(frozen=True)
class TechniqueActors:
    """Threat actors known to use one ATT&CK technique."""

    attack_id: str
    groups: tuple[str, ...] = ()
    malware: tuple[str, ...] = ()
    tools: tuple[str, ...] = ()

    @property
    def total(self) -> int:
        return len(self.groups) + len(self.malware) + len(self.tools)


class ThreatIntelClient(Protocol):
    """Read-only external lookups. Implementations must never raise on a miss."""

    def kev(self, cve_id: str) -> KevEntry | None:
        """KEV record for ``cve_id``, or ``None`` when not exploited in the wild."""

    def technique_actors(self, attack_id: str) -> TechniqueActors | None:
        """Actors and tooling attached to ``attack_id``, or ``None`` if unknown."""


@dataclass
class LocalThreatIntelClient:
    """Offline client backed by the CISA KEV catalogue and the ATT&CK STIX bundle.

    Loading is lazy and cached: importing the module downloads nothing and reads
    nothing, so unit tests stay offline and fast.
    """

    kev_path: Path = DEFAULT_KEV_PATH
    attack_path: Path = DEFAULT_ATTACK_PATH
    _kev: dict[str, KevEntry] | None = field(default=None, init=False, repr=False)
    _actors: dict[str, TechniqueActors] | None = field(default=None, init=False, repr=False)

    # ------------------------------------------------------------------- KEV
    def _load_kev(self) -> dict[str, KevEntry]:
        if self._kev is not None:
            return self._kev
        index: dict[str, KevEntry] = {}
        if self.kev_path.exists():
            payload = json.loads(self.kev_path.read_text(encoding="utf-8"))
            for row in payload.get("vulnerabilities", []):
                cve = str(row.get("cveID") or "").strip().upper()
                if not cve:
                    continue
                index[cve] = KevEntry(
                    cve_id=cve,
                    vendor=str(row.get("vendorProject") or ""),
                    product=str(row.get("product") or ""),
                    name=str(row.get("vulnerabilityName") or ""),
                    date_added=str(row.get("dateAdded") or ""),
                    due_date=str(row.get("dueDate") or ""),
                    ransomware=str(row.get("knownRansomwareCampaignUse") or ""),
                )
        self._kev = index
        return index

    def kev(self, cve_id: str) -> KevEntry | None:
        cve = (cve_id or "").strip().upper()
        if not CVE_RE.fullmatch(cve):
            return None
        return self._load_kev().get(cve)

    # --------------------------------------------------------------- ATT&CK
    def _load_actors(self) -> dict[str, TechniqueActors]:
        if self._actors is not None:
            return self._actors
        result: dict[str, TechniqueActors] = {}
        if not self.attack_path.exists():
            self._actors = result
            return result

        bundle = json.loads(self.attack_path.read_text(encoding="utf-8"))
        objects = bundle.get("objects", [])

        technique_by_stix: dict[str, str] = {}
        for obj in objects:
            if obj.get("type") != "attack-pattern":
                continue
            for ref in obj.get("external_references") or []:
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    technique_by_stix[obj["id"]] = str(ref["external_id"])
                    break

        names: dict[str, str] = {}
        kinds: dict[str, str] = {}
        for obj in objects:
            kind = obj.get("type")
            if kind in {"intrusion-set", "malware", "tool"} and obj.get("name"):
                names[obj["id"]] = str(obj["name"])
                kinds[obj["id"]] = kind

        buckets: dict[str, dict[str, list[str]]] = defaultdict(
            lambda: {"intrusion-set": [], "malware": [], "tool": []}
        )
        for rel in objects:
            if rel.get("type") != "relationship" or rel.get("relationship_type") != "uses":
                continue
            attack_id = technique_by_stix.get(rel.get("target_ref", ""))
            source_id = rel.get("source_ref", "")
            if attack_id and source_id in names:
                bucket = buckets[attack_id][kinds[source_id]]
                name = names[source_id]
                if name not in bucket:
                    bucket.append(name)

        for attack_id, bucket in buckets.items():
            result[attack_id] = TechniqueActors(
                attack_id=attack_id,
                groups=tuple(sorted(bucket["intrusion-set"])),
                malware=tuple(sorted(bucket["malware"])),
                tools=tuple(sorted(bucket["tool"])),
            )
        self._actors = result
        return result

    def technique_actors(self, attack_id: str) -> TechniqueActors | None:
        code = (attack_id or "").strip()
        if not _ATTACK_STRICT.match(code):
            return None
        found = self._load_actors().get(code)
        if found is not None:
            return found
        # ATT&CK STIX does not list every sub-technique explicitly: fall back one level up
        # (T1059.001.001 -> T1059.001 -> T1059), never more, so the match stays meaningful.
        parts = code.split(".")
        for depth in range(len(parts) - 1, 1, -1):
            parent = ".".join(parts[:depth])
            found = self._load_actors().get(parent)
            if found is not None:
                return found
        return self._load_actors().get(parts[0])


@dataclass
class ThreatIntelOutcome:
    """What the node returns to the graph."""

    evidence: list[Evidence] = field(default_factory=list)
    audit: list[AgentOutput] = field(default_factory=list)
    cves: tuple[str, ...] = ()
    techniques: tuple[str, ...] = ()
    failed: int = 0


def _identifiers(
    alert: Alert, pattern: re.Pattern[str], limit: int, extra: str = ""
) -> tuple[str, ...]:
    """Collect identifiers from the alert, in order, without duplicates."""
    found: list[str] = []
    if extra and pattern.search(extra):
        found.append(extra.strip())
    haystack = " ".join(
        str(value) for key, value in alert.model_dump().items()
        if key not in {"alert_id", "hostname"} and isinstance(value, str)
    )
    for match in pattern.findall(haystack):
        if match not in found:
            found.append(match)
    return tuple(dict.fromkeys(item.upper() for item in found))[:limit]


def run_threat_intel(
    alert: Alert,
    client: ThreatIntelClient,
    max_cves: int = 3,
    max_names: int = 3,
) -> ThreatIntelOutcome:
    """Enrich an alert with external knowledge about its CVEs and ATT&CK ids."""
    outcome = ThreatIntelOutcome()
    started = time.perf_counter()

    def call(tool: str, args: dict[str, Any], fn: Callable[[], Any]) -> Any:
        t0 = time.perf_counter()
        error: str | None = None
        value = None
        try:
            value = fn()
        except Exception as exc:  # a lookup failure must never break the workflow
            error = sanitize(f"{type(exc).__name__}: {exc}", 200)
            outcome.failed += 1
        outcome.audit.append(
            AgentOutput(
                agent_name="threat_intel",
                input={"tool": tool, **args},
                output={
                    "ok": error is None,
                    "found": value is not None,
                    "error": error,
                },
                tool_calls=[{"tool": tool, "args": args, "ok": error is None}],
                model=type(client).__name__,
                latency_ms=round((time.perf_counter() - t0) * 1000, 1),
            )
        )
        return value

    # ---------------------------------------------------------------- CVE / KEV
    cves = _identifiers(alert, CVE_RE, max_cves)
    outcome.cves = cves
    for cve in cves:
        entry = call("kev", {"cve_id": cve}, lambda cve=cve: client.kev(cve))
        if entry is None:
            outcome.evidence.append(
                Evidence(
                    origin="threat_intel",
                    ref=cve,
                    title=f"{cve} not in CISA KEV",
                    text=(
                        f"{cve} is absent from the CISA KEV catalogue ({len(cves)} id(s) checked "
                        f"for alert {_text(alert.alert_id, 40)}). Absence from KEV means no "
                        "confirmed in-the-wild exploitation, not that the CVE is harmless."
                    ),
                    source_type="kev",
                    facts={"kind": "kev_absence", "cve": cve},
                )
            )
            continue
        ransomware = entry.ransomware.lower()
        ransom_flag = "Known" if ransomware in {"known", "yes", "true"} else "Unknown"
        outcome.evidence.append(
            Evidence(
                origin="threat_intel",
                ref=cve,
                title=_text(entry.name, 120) or f"{cve} in CISA KEV",
                text=(
                    f"{cve} is listed in CISA KEV (added {_text(entry.date_added, 10)}, "
                    f"remediation due {_text(entry.due_date, 10)}) for "
                    f"{_text(entry.vendor, 40)} {_text(entry.product, 40)}. "
                    f"Known ransomware campaign use: {ransom_flag}."
                ),
                source_type="kev",
                facts={
                    "kind": "kev",
                    "cve": cve,
                    "vendor": _text(entry.vendor, 40),
                    "product": _text(entry.product, 40),
                    "date_added": _text(entry.date_added, 10),
                    "due_date": _text(entry.due_date, 10),
                    "ransomware": ransom_flag,
                },
            )
        )

    # ------------------------------------------------------ ATT&CK / threat actors
    techniques = _identifiers(alert, ATTACK_RE, 3, extra=alert.mitre_technique or "")
    outcome.techniques = techniques
    for attack_id in techniques:
        actors = call(
            "technique_actors", {"attack_id": attack_id},
            lambda attack_id=attack_id: client.technique_actors(attack_id),
        )
        if actors is None or actors.total == 0:
            outcome.evidence.append(
                Evidence(
                    origin="threat_intel",
                    ref=attack_id,
                    title=f"No actor reported for {attack_id}",
                    text=(
                        f"No intrusion set, malware or tool is attached to {attack_id} in the "
                        "local ATT&CK bundle. This is a data-coverage limit, not evidence that "
                        "the technique is unused."
                    ),
                    source_type="attack",
                    facts={"kind": "attack_no_actor", "attack_id": attack_id},
                )
            )
            continue
        sample = ", ".join(
            _text(name, 60) for name in (actors.groups[:max_names] or actors.malware[:max_names])
        )
        outcome.evidence.append(
            Evidence(
                origin="threat_intel",
                ref=attack_id,
                title=f"Actors using {attack_id}",
                text=(
                    f"{attack_id} is used by {len(actors.groups)} tracked group(s), "
                    f"{len(actors.malware)} malware famil(ies) and {len(actors.tools)} tool(s) "
                    f"in ATT&CK"
                    + (f" (e.g. {sample})." if sample else ".")
                ),
                source_type="attack",
                facts={
                    "kind": "technique_actors",
                    "attack_id": attack_id,
                    "groups": len(actors.groups),
                    "malware": len(actors.malware),
                    "tools": len(actors.tools),
                },
            )
        )

    outcome.audit.append(
        AgentOutput(
            agent_name="threat_intel",
            input={"alert_id": alert.alert_id},
            output={
                "cves": len(cves),
                "techniques": len(techniques),
                "evidence": len(outcome.evidence),
                "failed": outcome.failed,
            },
            model=type(client).__name__,
            latency_ms=round((time.perf_counter() - started) * 1000, 1),
        )
    )
    return outcome


def make_threat_intel_node(client: ThreatIntelClient, **kwargs: Any) -> Callable[[SOCState], dict]:
    """LangGraph node: adds ``evidence`` (origin ``threat_intel``) and ``audit``."""

    def threat_intel_node(state: SOCState) -> dict:
        outcome = run_threat_intel(Alert.model_validate(state["alert"]), client, **kwargs)
        return {
            "evidence": [item.model_dump() for item in outcome.evidence],
            "audit": [entry.model_dump() for entry in outcome.audit],
        }

    return threat_intel_node
