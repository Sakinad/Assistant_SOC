"""Triage agent (week 2): classify an alert as category / severity / MITRE technique.

The fine-tuned model of Fati was trained on one exact prompt, so the prompt and the
parsing rules below are ported **verbatim** from ``evaluation/evaluate.py``
(``alert_prompt``, ``parse_alert``, ``unsupported_entities``). A test compares them
with the originals so the two files cannot drift apart.

The agent adds what the benchmark script does not need:

* output validation (``TriageResult``) and one repair attempt on invalid output;
* MITRE check against ``evaluation/data/mitre_attack_ids.txt``: an invented technique
  (e.g. T1487 instead of T1486) is replaced by ``none`` and the original is logged;
* a mocked tool lookup (asset criticality) recorded in the audit entry;
* a routing rule: close low-risk alerts, unless the asset is critical;
* fail-safe: when the model output is unusable, the alert goes to investigation.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Optional, Protocol

from pydantic import ValidationError

from cybersoc.agents.mocks import get_asset_criticality
from cybersoc.agents.schemas import (
    CATEGORIES,
    SEVERITIES,
    AgentOutput,
    Alert,
    TriageResult,
    is_valid_mitre,
    load_valid_mitre,
)
from cybersoc.agents.state import SOCState


class LLM(Protocol):
    """Same contract as ``cybersoc.rag.pipeline.LLM`` (redeclared: that module needs numpy/chroma)."""

    name: str

    def generate(self, messages: Sequence[dict[str, str]], *, max_new_tokens: int) -> str:
        ...


# --------------------------------------------------------------------------
# Prompt (identical to evaluation/evaluate.py, PROMPT_VERSION v2-explanation)
# --------------------------------------------------------------------------
SYSTEM_PROMPT = "You are a cybersecurity SOC assistant. Follow the requested output format exactly."
PROMPT_VERSION = "v2-explanation"
MAX_NEW_TOKENS = 150

# evaluate.py formats Python *lists* inside the prompt, so we must too
_CATEGORY_LIST = list(CATEGORIES)
_SEVERITY_LIST = list(SEVERITIES)

REPAIR_PROMPT = (
    "Your previous answer was not valid. Return ONLY a JSON object with the keys "
    "\"category\", \"severity\", \"mitre\" and \"explanation\"."
)


def alert_prompt(alert_text: str) -> str:
    return (f"Classify this security alert.\nAlert: {alert_text}\n"
            f"Return ONLY a JSON object with these keys: "
            f"\"category\" (one of {_CATEGORY_LIST}), "
            f"\"severity\" (one of {_SEVERITY_LIST}), "
            f"\"mitre\" (a MITRE ATT&CK technique ID such as T1110, or \"none\" if benign), "
            f"\"explanation\" (one short sentence, at most 25 words, using only facts from the alert).")


# --------------------------------------------------------------------------
# Parsing (ported from evaluation/evaluate.py)
# --------------------------------------------------------------------------
def _first_keyword(text: str, words: Sequence[str]) -> Optional[str]:
    low = text.lower()
    found = [(low.find(w), w) for w in words if w in low]
    return min(found)[1] if found else None


def _field(text: str, key: str) -> Optional[str]:
    m = re.search(r'"%s"\s*:\s*"([^"]*)"' % key, text)
    return m.group(1) if m else None


def parse_triage_output(text: str) -> dict[str, Any]:
    """Extract category, severity, MITRE id, explanation and JSON validity from model text."""
    d = None
    for pat in (r"\{.*\}", r"\{.*?\}"):
        m = re.search(pat, text, re.S)
        if m:
            try:
                d = json.loads(m.group(0))
                break
            except json.JSONDecodeError:
                pass
    json_ok = isinstance(d, dict)
    if not json_ok:
        d = {k: _field(text, k) for k in ("category", "severity", "mitre", "explanation")}
    cat = str(d.get("category") or "").strip().lower().replace(" ", "_").replace("-", "_")
    sev = str(d.get("severity") or "").strip().lower()
    mitre = str(d.get("mitre") or "")
    explanation = str(d.get("explanation") or "")
    if cat not in CATEGORIES:
        cat = _first_keyword(text, CATEGORIES) or "unknown"
        json_ok = False
    if sev not in SEVERITIES:
        sev = _first_keyword(text, SEVERITIES) or "unknown"
        json_ok = False
    t = re.search(r"T\d{4}(?:\.\d{3})?", (mitre or text).upper())
    mitre_full = t.group(0) if t else "none"
    return {"category": cat, "severity": sev, "mitre": mitre_full,
            "explanation": explanation, "format_ok": json_ok}


IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
HOST = re.compile(r"\b[A-Za-z]{2,}-[A-Za-z]*\d+[A-Za-z0-9-]*\b")


def unsupported_entities(explanation: str, alert_text: str) -> list[str]:
    """IP, CVE or host names cited in the explanation but absent from the alert."""
    low = alert_text.lower()
    ents = IPV4.findall(explanation) + CVE.findall(explanation)
    ents += HOST.findall(CVE.sub(" ", explanation))
    return sorted({e for e in ents if e.lower() not in low})


# --------------------------------------------------------------------------
# Agent
# --------------------------------------------------------------------------
@dataclass
class TriageOutcome:
    result: Optional[TriageResult]       # None when the model output was unusable
    audit: AgentOutput
    asset_criticality: Optional[str]


def classify_text(
    alert_id: str,
    alert_text: str,
    llm: LLM,
    *,
    hostname: Optional[str] = None,
    valid_mitre: Optional[frozenset[str]] = None,
    asset_lookup: Callable[[str], str] = get_asset_criticality,
    max_attempts: int = 2,
) -> TriageOutcome:
    """Classify one alert given as free text (the form the model was trained on)."""
    started = time.perf_counter()
    tool_calls: list[dict[str, Any]] = []

    criticality: Optional[str] = None
    if hostname:
        try:
            criticality = asset_lookup(hostname)
            tool_calls.append({"tool": "get_asset_criticality",
                               "args": {"hostname": hostname}, "result": criticality})
        except Exception as exc:  # a failing tool must not stop the triage
            tool_calls.append({"tool": "get_asset_criticality",
                               "args": {"hostname": hostname}, "error": str(exc)})

    if valid_mitre is None:
        try:
            valid_mitre = load_valid_mitre()
        except OSError:
            valid_mitre = None           # file not found: MITRE check skipped, logged below

    base = [{"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": alert_prompt(alert_text)}]
    messages = list(base)
    parsed: dict[str, Any] = {}
    raw = ""
    attempts = 0
    for attempts in range(1, max_attempts + 1):
        raw = llm.generate(messages, max_new_tokens=MAX_NEW_TOKENS)
        parsed = parse_triage_output(raw)
        labels_ok = parsed["category"] in CATEGORIES and parsed["severity"] in SEVERITIES
        if parsed["format_ok"] and labels_ok:
            break
        # greedy decoding would repeat itself, so the retry shows the model its own mistake
        messages = base + [{"role": "assistant", "content": raw},
                           {"role": "user", "content": REPAIR_PROMPT}]

    labels_ok = parsed.get("category") in CATEGORIES and parsed.get("severity") in SEVERITIES
    output: dict[str, Any] = {"attempts": attempts, "format_ok": parsed.get("format_ok", False),
                              "prompt_version": PROMPT_VERSION, "raw": raw[:500]}
    result: Optional[TriageResult] = None

    if labels_ok:
        mitre = parsed["mitre"]
        if valid_mitre is None:
            output["mitre_check"] = "skipped (mitre_attack_ids.txt not found)"
        elif not is_valid_mitre(mitre, valid_mitre):
            output["mitre_corrected_from"] = mitre
            mitre = "none"
        try:
            result = TriageResult(alert_id=alert_id, category=parsed["category"],
                                  severity=parsed["severity"], mitre=mitre,
                                  explanation=parsed["explanation"])
        except ValidationError as exc:
            output["error"] = f"schema validation failed: {exc.errors()[0]['msg']}"
        else:
            output["triage"] = result.model_dump()
            output["unsupported_entities"] = unsupported_entities(result.explanation, alert_text)
    else:
        output["error"] = f"unusable model output after {attempts} attempt(s)"

    audit = AgentOutput(
        agent_name="triage",
        input={"alert_id": alert_id, "alert_text": alert_text},
        output=output,
        tool_calls=tool_calls,
        model=getattr(llm, "name", None),
        latency_ms=round((time.perf_counter() - started) * 1000, 1),
    )
    return TriageOutcome(result=result, audit=audit, asset_criticality=criticality)


def run_triage(alert: Alert | dict, llm: LLM, **kwargs: Any) -> TriageOutcome:
    """Classify a normalized Wazuh alert (``Alert`` or dict)."""
    alert = alert if isinstance(alert, Alert) else Alert.model_validate(alert)
    return classify_text(alert.alert_id, alert.to_text(), llm, hostname=alert.hostname, **kwargs)


# --------------------------------------------------------------------------
# LangGraph pieces
# --------------------------------------------------------------------------
def make_triage_node(llm: LLM, **kwargs: Any) -> Callable[[SOCState], dict]:
    """Build the LangGraph node. A malformed alert raises (it must not be dropped silently)."""

    def triage_node(state: SOCState) -> dict:
        outcome = run_triage(state["alert"], llm, **kwargs)
        return {
            "triage": outcome.result.model_dump() if outcome.result else None,
            "asset_criticality": outcome.asset_criticality,
            "audit": [outcome.audit.model_dump()],
        }

    return triage_node


CRITICAL_ASSETS = frozenset({"high", "critical"})
WAZUH_LEVEL_NO_CLOSE = 7     # Wazuh level from which an alert is never closed automatically


def route_after_triage(state: SOCState) -> Literal["close", "investigate"]:
    """Conditional edge. Close only clearly low-risk alerts; otherwise investigate.

    An alert is *low risk* when its severity is ``low``, or when it is ``benign`` with a
    low/medium severity (``benign`` with high/critical is contradictory). A low-risk alert
    is still investigated when:

    * the asset is high/critical (``asset_criticality``);
    * the Wazuh level is 7 or more (e.g. file integrity change, level 7);
    * the model says ``none`` although Wazuh mapped a MITRE technique
      (the 8 trained categories do not cover integrity or defense-evasion alerts).

    An unusable triage (``None``) is always investigated (fail-safe).
    """
    triage = state.get("triage")
    if not triage:
        return "investigate"
    severity, category = triage["severity"], triage["category"]
    low_risk = severity == "low" or (category == "benign" and severity == "medium")
    if not low_risk:
        return "investigate"
    if state.get("asset_criticality") in CRITICAL_ASSETS:
        return "investigate"
    alert = state.get("alert") or {}
    if (alert.get("severity") or 0) >= WAZUH_LEVEL_NO_CLOSE:
        return "investigate"
    if alert.get("mitre_technique") and triage.get("mitre") == "none":
        return "investigate"
    return "close"
