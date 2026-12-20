"""Data contracts shared by the SOC agents (Pydantic v2).

Aligned with the formats already used in the repository:

* normalized Wazuh alert -> ``docs/kg_schema.md`` ("Format des alertes normalisees")
* triage output          -> ``evaluation/README.md`` (category / severity / mitre / explanation)
* retrieved passages     -> ``cybersoc.rag.pipeline.Source``

Keep ``docs/agents_interfaces.md`` in sync with this file.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# --------------------------------------------------------------------------
# Vocabulary shared with evaluation/evaluate.py (Fati)
# --------------------------------------------------------------------------
CATEGORIES = (
    "brute_force", "port_scan", "sql_injection", "phishing",
    "ransomware", "data_exfiltration", "privilege_escalation", "benign",
)
SEVERITIES = ("low", "medium", "high", "critical")

Category = Literal[
    "brute_force", "port_scan", "sql_injection", "phishing",
    "ransomware", "data_exfiltration", "privilege_escalation", "benign",
]
Severity = Literal["low", "medium", "high", "critical"]

MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

# src/cybersoc/agents/schemas.py -> parents[3] is the repository root
DEFAULT_MITRE_FILE = (
    Path(__file__).resolve().parents[3] / "evaluation" / "data" / "mitre_attack_ids.txt"
)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


# --------------------------------------------------------------------------
# MITRE validation (same file and format as evaluation/evaluate.py)
# --------------------------------------------------------------------------
@lru_cache(maxsize=4)
def load_valid_mitre(path: Optional[str] = None) -> frozenset[str]:
    """Valid ATT&CK ids, one per line (name after a tab, '#' = comment)."""
    file = Path(path) if path else DEFAULT_MITRE_FILE
    ids: set[str] = set()
    with file.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip() and not line.startswith("#"):
                ids.add(line.split("\t")[0].strip())
    return frozenset(ids)


def is_valid_mitre(mitre: str, valid_ids: Optional[frozenset[str]] = None) -> bool:
    """``none`` is acceptable (no technique claimed); anything else must exist in ATT&CK."""
    if mitre == "none":
        return True
    ids = valid_ids if valid_ids is not None else load_valid_mitre()
    return mitre in ids


# --------------------------------------------------------------------------
# Alert (Sakina -> agents), format of docs/kg_schema.md
# --------------------------------------------------------------------------
class Alert(BaseModel):
    """Normalized Wazuh alert. Extra fields are kept, not rejected."""

    model_config = ConfigDict(extra="allow", coerce_numbers_to_str=True)

    alert_id: str = Field(min_length=1)
    hostname: str = Field(min_length=1)
    timestamp: Optional[str] = None
    severity: Optional[int] = Field(default=None, ge=0, le=15)  # Wazuh level, NOT the triage severity
    rule_id: Optional[str] = None
    rule_desc: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    user: Optional[str] = None
    mitre_technique: Optional[str] = None

    def to_text(self) -> str:
        """Free-text form of the alert, the input style the triage model was tuned on.

        The Wazuh MITRE hint is deliberately left out so the model decides by itself.
        """
        head = f"Wazuh rule {self.rule_id}" if self.rule_id else "Wazuh alert"
        if self.severity is not None:
            head += f" (level {self.severity})"
        if self.rule_desc:
            # Wazuh descriptions end with a period ("sshd: authentication failed.")
            head += f": {self.rule_desc.strip().rstrip('.')}"
        parts = [head, f"on host {self.hostname}"]
        if self.src_ip:
            parts.append(f"from {self.src_ip}")
        if self.dst_ip:
            parts.append(f"to {self.dst_ip}")
        if self.user:
            parts.append(f"for user {self.user}")
        return " ".join(parts) + "."


# --------------------------------------------------------------------------
# Triage (agent <-> fine-tuned SLM of Fati)
# --------------------------------------------------------------------------
class TriageResult(BaseModel):
    """Output format of the triage model: category, severity, mitre, explanation."""

    alert_id: str
    category: Category
    severity: Severity
    mitre: str = "none"
    explanation: str = ""

    @field_validator("mitre")
    @classmethod
    def _mitre_format(cls, value: str) -> str:
        value = value.strip()
        if value.lower() == "none":
            return "none"
        value = value.upper()
        if not MITRE_RE.match(value):
            raise ValueError(f"not an ATT&CK id: {value!r}")
        return value

    def mitre_is_valid(self, valid_ids: Optional[frozenset[str]] = None) -> bool:
        """False when the model invented a technique (e.g. T1487 instead of T1486)."""
        return is_valid_mitre(self.mitre, valid_ids)


# --------------------------------------------------------------------------
# Evidence (RAG / KG / threat intel -> agents)
# --------------------------------------------------------------------------
class Evidence(BaseModel):
    origin: Literal["vector", "graph", "threat_intel", "logs"]
    ref: str = ""            # ATT&CK / CVE / CWE id, or a KG node key
    title: str = ""
    text: str
    score: Optional[float] = None
    source_type: str = ""    # attack, cwe, kev, cti ...
    chunk_id: Optional[str] = None
    facts: dict[str, Any] = Field(default_factory=dict)   # structured values for the risk agent

    @classmethod
    def from_rag_source(cls, source: Any) -> "Evidence":
        """Adapt a ``cybersoc.rag.pipeline.Source`` (duck-typed, no import needed)."""
        return cls(
            origin="vector",
            ref=str(source.source_id),
            title=str(source.title),
            text=str(source.snippet),
            score=float(source.score),
            source_type=str(source.source_type),
            chunk_id=str(source.chunk_id),
        )


# --------------------------------------------------------------------------
# Risk and response
# --------------------------------------------------------------------------
class RiskAssessment(BaseModel):
    alert_id: str
    score: int = Field(ge=0, le=100)
    level: Severity
    justification: str
    signals: list[str] = Field(default_factory=list)      # named indicators behind the score


ActionType = Literal["block_ip", "isolate_host", "disable_user", "create_ticket", "collect_logs"]
ALLOWED_ACTIONS = ("block_ip", "isolate_host", "disable_user", "create_ticket", "collect_logs")

# Never touched by an automated action (Wazuh manager of the lab, see wazuh/attack-log.md).
DEFAULT_PROTECTED_TARGETS = frozenset({"192.168.56.10"})

_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")


class ResponseAction(BaseModel):
    """A proposed response. It is only *proposed*: execution needs human approval."""

    alert_id: Optional[str] = None
    action_type: ActionType
    target: str
    reason: str = Field(min_length=1)
    risk_level: Literal["low", "medium", "high"]
    requires_approval: Literal[True] = True   # the prototype never executes without approval
    dry_run: bool = True

    @model_validator(mode="after")
    def _check_target(self) -> "ResponseAction":
        target = self.target.strip()
        if self.action_type == "block_ip":
            ip = ipaddress.ip_address(target)  # ValueError -> ValidationError
            if (ip.is_loopback or ip.is_unspecified or ip.is_multicast
                    or ip.is_link_local or ip.is_reserved):
                raise ValueError(f"refusing to act on a non-routable address: {target}")
        elif not _SAFE_NAME.match(target):
            raise ValueError(f"unsafe target name: {target!r}")
        self.target = target
        return self


def check_policy(
    action: ResponseAction,
    protected_targets: frozenset[str] = DEFAULT_PROTECTED_TARGETS,
) -> list[str]:
    """Business rules on top of the schema. Empty list = allowed."""
    violations: list[str] = []
    if action.target in protected_targets:
        violations.append(f"target {action.target} is protected")
    return violations


# --------------------------------------------------------------------------
# Audit and approval
# --------------------------------------------------------------------------
class AgentOutput(BaseModel):
    """Envelope of one agent step; also the audit-trail entry."""

    agent_name: str
    input: dict[str, Any]
    output: dict[str, Any]
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    model: Optional[str] = None
    latency_ms: Optional[float] = None
    timestamp: str = Field(default_factory=_now)


class ApprovalDecision(BaseModel):
    """Payload sent by the dashboard / API to resume the paused workflow."""

    alert_id: str
    decision: Literal["approved", "rejected"]
    approver: str = Field(min_length=1)
    comment: Optional[str] = None
    decided_at: str = Field(default_factory=_now)
