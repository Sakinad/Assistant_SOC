"""Mocked tools and a stand-in model, so the agents can be built and tested without
a GPU, a Neo4j server or a vector index (week 2).

Each mock is replaced later by the real module:

* ``get_asset_criticality`` -> Neo4j, ``Host.criticality`` (docs/kg_schema.md)
* ``StubTriageLLM``         -> Fati's fine-tuned model served over HTTP (week 7)
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence

# --------------------------------------------------------------------------
# Mocked tool: asset criticality (Host.criticality in the knowledge graph)
# --------------------------------------------------------------------------
MOCK_ASSET_CRITICALITY = {
    "victime-ubuntu": "medium",   # Wazuh lab victim
    "web-01": "high",
    "srv-db01": "critical",
    "DC01": "critical",
}
DEFAULT_ASSET_CRITICALITY = "medium"


def get_asset_criticality(hostname: str) -> str:
    """Return low | medium | high | critical (vocabulary to confirm with Karima)."""
    return MOCK_ASSET_CRITICALITY.get(hostname, DEFAULT_ASSET_CRITICALITY)


# --------------------------------------------------------------------------
# Stand-in models (same interface as cybersoc.rag.pipeline.LLM)
# --------------------------------------------------------------------------
# (keywords, category, severity, mitre), checked in order, first match wins
_RULES: list[tuple[tuple[str, ...], str, str, str]] = [
    (("union select", "or 1=1", "sql injection", "sqli"), "sql_injection", "high", "T1190"),
    (("ransom", ".encrypted", ".locked", "shadow copies", "vssadmin"), "ransomware", "critical", "T1486"),
    (("phishing", "malicious attachment", "credential harvesting", "spoofed"), "phishing", "high", "T1566"),
    (("exfiltrat", "large outbound", "uploaded"), "data_exfiltration", "high", "T1041"),
    (("unique ports", "port scan", "portscan", "syn scan"), "port_scan", "medium", "T1046"),
    (("failed password", "failed login", "failed ssh", "authentication failed",
      "authentication failure", "authentication failures", "login failure", "logon failure",
      "missed the password", "wrong password", "incorrect password", "bad password",
      "invalid password", "invalid user", "invalid credentials", "multiple failed",
      "repeated failed", "access denied", "account lockout", "account locked",
      "credential guessing", "password guessing", "password spray", "brute",
      "eventid 4625"), "brute_force", "medium", "T1110"),
    (("new user added", "sudo", "privilege", "useradd", "admin group"), "privilege_escalation", "high", "T1548"),
]

_ALERT_RE = re.compile(r"Alert: (.*?)\nReturn ONLY", re.S)


BRUTE_FORCE_MIN_ATTEMPTS = 3     # attempts needed for the count-only fallback
BRUTE_FORCE_HIGH_ATTEMPTS = 10   # attempts that raise the severity to "high"

_COUNT_RE = re.compile(
    r"(\d+)\s*(?:x\s*)?(?:times|attempts?|tries|failures?|failed|failed (?:logins?|attempts?)|events?)\b"
    r"|(?:attempts?|failures?|count)\s*[:=]\s*(\d+)")
_AUTH_WORD_RE = re.compile(r"password|login|logon|auth|credential|ssh|rdp|account")


def _attempt_count(low: str) -> int:
    """Largest attempt count written in the alert ("15 failed logins", "attempts=7")."""
    counts = [int(a or b) for a, b in _COUNT_RE.findall(low)]
    return max(counts, default=0)


def classify_by_rules(alert_text: str) -> dict:
    """Crude keyword classifier. It only exists to exercise the plumbing."""
    low = alert_text.lower()
    attempts = _attempt_count(low)
    for keywords, category, severity, mitre in _RULES:
        hit = next((k for k in keywords if k in low), None)
        if hit:
            if category == "brute_force" and "successful" in low and "no successful" not in low:
                severity = "critical"
            elif category == "brute_force" and attempts >= BRUTE_FORCE_HIGH_ATTEMPTS:
                severity = "high"   # many attempts in one alert: a burst, not a typo
            return {"category": category, "severity": severity, "mitre": mitre,
                    "explanation": f"Matched the keyword '{hit}' in the alert."}
    # Fallback: a bare "N failed/invalid/wrong ... attempts" with no known keyword.
    if attempts >= BRUTE_FORCE_MIN_ATTEMPTS and _AUTH_WORD_RE.search(low):
        severity = "high" if attempts >= BRUTE_FORCE_HIGH_ATTEMPTS else "medium"
        return {"category": "brute_force", "severity": severity, "mitre": "T1110",
                "explanation": f"{attempts} authentication attempts mentioned in the alert."}
    return {"category": "benign", "severity": "low", "mitre": "none",
            "explanation": "No suspicious pattern found in the alert."}


class StubTriageLLM:
    """Deterministic rule-based replacement for the fine-tuned triage model."""

    name = "stub-triage"

    def generate(self, messages: Sequence[dict[str, str]], *, max_new_tokens: int) -> str:
        for message in messages:
            found = _ALERT_RE.search(message.get("content", ""))
            if found:
                return json.dumps(classify_by_rules(found.group(1)))
        return json.dumps(classify_by_rules(""))


class ScriptedLLM:
    """Returns pre-written answers in order (the last one repeats). Used by the tests."""

    name = "scripted"

    def __init__(self, responses: Sequence[str]) -> None:
        self.responses = list(responses)
        self.calls: list[list[dict[str, str]]] = []

    def generate(self, messages: Sequence[dict[str, str]], *, max_new_tokens: int) -> str:
        self.calls.append([dict(m) for m in messages])
        index = min(len(self.calls) - 1, len(self.responses) - 1)
        return self.responses[index]


# --------------------------------------------------------------------------
# Mock knowledge base (week 4): same shape as cybersoc.rag.pipeline.Source
# --------------------------------------------------------------------------
import re as _re
from dataclasses import asdict, dataclass
from typing import Any, Optional


@dataclass(frozen=True)
class MockSource:
    """Same fields as ``cybersoc.rag.pipeline.Source`` (Maroua), so the adapter is shared."""

    index: int
    chunk_id: str
    source_id: str
    title: str
    source_type: str
    score: float
    snippet: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# Short passages written for the mock, in our own words (not copied from MITRE).
MOCK_KB: list[dict[str, str]] = [
    {"source_id": "T1110", "title": "Brute Force", "source_type": "attack",
     "text": "Adversaries guess or systematically try many passwords to gain access to accounts. "
             "Detection: many failed authentication events against one or more accounts from the same source in a short time."},
    {"source_id": "T1110.001", "title": "Password Guessing", "source_type": "attack",
     "text": "An adversary repeatedly tries likely passwords against a service such as SSH or RDP. "
             "Watch for bursts of failed logins, often for common usernames like root or admin, followed by a success."},
    {"source_id": "T1078", "title": "Valid Accounts", "source_type": "attack",
     "text": "Attackers use legitimate credentials, for example obtained by guessing, to log in and blend in. "
             "A successful login right after a burst of failures from the same source is a strong sign of compromise."},
    {"source_id": "T1136", "title": "Create Account", "source_type": "attack",
     "text": "Adversaries create local or domain accounts to keep access. "
             "Alert on new user creation outside change windows, especially right after a suspicious login."},
    {"source_id": "T1548", "title": "Abuse Elevation Control Mechanism", "source_type": "attack",
     "text": "Attackers abuse mechanisms such as sudo to run commands with higher privileges. "
             "Review sudo use by accounts that were just created or that logged in from unusual sources."},
    {"source_id": "T1562.001", "title": "Disable or Modify Tools", "source_type": "attack",
     "text": "Adversaries stop or tamper with security tools, such as a monitoring agent, to avoid detection. "
             "A stopped agent on a host under attack should be treated as suspicious."},
    {"source_id": "T1565", "title": "Data Manipulation", "source_type": "attack",
     "text": "Attackers modify data or files to affect their integrity. "
             "File integrity monitoring alerts on sensitive paths can reveal this activity."},
    {"source_id": "T1046", "title": "Network Service Discovery", "source_type": "attack",
     "text": "Adversaries scan hosts to find open ports and running services. "
             "Many connections to different ports from one source in a short time indicate a port scan."},
    {"source_id": "T1486", "title": "Data Encrypted for Impact", "source_type": "attack",
     "text": "Ransomware encrypts files to deny access and demand payment. "
             "Signs include many files renamed with a new extension and a ransom note."},
    {"source_id": "T1190", "title": "Exploit Public-Facing Application", "source_type": "attack",
     "text": "Attackers exploit weaknesses in internet-facing applications, including SQL injection in web forms and APIs. "
             "Look for injection strings in request parameters and unusual error responses."},
    {"source_id": "T1566", "title": "Phishing", "source_type": "attack",
     "text": "Adversaries send deceptive messages with malicious attachments or links to steal credentials or run code."},
    {"source_id": "T1041", "title": "Exfiltration Over C2 Channel", "source_type": "attack",
     "text": "Data is sent out over the same channel used for command and control. "
             "Large outbound transfers to rare destinations are a typical signal."},
    {"source_id": "CWE-307", "title": "Improper Restriction of Excessive Authentication Attempts", "source_type": "cwe",
     "text": "The product does not limit failed authentication attempts, which makes password guessing practical. "
             "Mitigations: rate limiting, account lockout and multi-factor authentication."},
    {"source_id": "CWE-89", "title": "SQL Injection", "source_type": "cwe",
     "text": "Untrusted input is placed into a SQL query without proper handling, letting an attacker change the query. "
             "Mitigation: parameterized queries and input validation."},
]

_STOPWORDS = frozenset("a an and are as at be by for from in is it of on or that the to was with".split())


def _tokens(text: str) -> set[str]:
    return {t for t in _re.findall(r"[a-z0-9.]+", text.lower()) if t not in _STOPWORDS and len(t) > 1}


class MockRetriever:
    """Keyword retriever with the same ``retrieve(question, top_k)`` contract as ``VectorRAG``."""

    def __init__(self, kb: Optional[list[dict[str, str]]] = None) -> None:
        self.kb = kb if kb is not None else MOCK_KB
        self.queries: list[str] = []

    def retrieve(self, question: str, top_k: Optional[int] = None) -> list[MockSource]:
        self.queries.append(question)
        wanted = _tokens(question)
        lowered = question.lower()
        scored = []
        for position, item in enumerate(self.kb):
            doc = _tokens(f"{item['title']} {item['text']} {item['source_id']}")
            overlap = len(wanted & doc) / max(len(wanted), 1)
            if item["source_id"].lower() in lowered:
                overlap += 0.5
            if overlap > 0:
                scored.append((min(overlap, 1.0), position, item))
        scored.sort(key=lambda row: (-row[0], row[1]))
        limit = top_k or 5
        return [MockSource(index=rank, chunk_id=f"mock-{item['source_id']}", source_id=item["source_id"],
                           title=f"{item['title']} (mock KB)", source_type=item["source_type"],
                           score=round(score, 4), snippet=item["text"])
                for rank, (score, _, item) in enumerate(scored[:limit], start=1)]
