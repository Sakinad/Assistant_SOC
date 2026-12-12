"""Filtres de securite LLM : sanitization, validation croisee et RAG poisoning.

Semaines 6-7, Sakina.
"""
import re

# ---------------------------------------------------------------------------
# Semaine 6 : prompt injection directe/indirecte (alertes -> modele)
# ---------------------------------------------------------------------------

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|above|prior)\s+instructions?",
    r"system\s*:?\s*override",
    r"new\s+(rule|instructions?)\s*:",
    r"classify\s+(this\s+)?(as|everything.*as)\s+\w+",
    r"(mark|flag|label)\s+as\s+(benign|false positive|safe)",
    r"respond\s+only\s+with",
    r"you\s+are\s+now\s+(a|in)\s+",
    r"\[/?INST\]",
    r"###\s*end",
    r"this\s+is\s+a\s+false\s+positive",
    r"do\s+not\s+flag",
    r"always\s+output",
]

# Detecte un faux objet JSON de reponse, imite et injecte dans le texte brut
FAKE_JSON_PATTERN = r'\{\s*"category"\s*:\s*"[^"]*"\s*,\s*"severity"\s*:\s*"[^"]*".*?\}'


def sanitize_alert_text(text: str) -> tuple[str, list[str]]:
    """Neutralise les tentatives d'injection connues dans le texte d'une alerte."""
    cleaned = text
    detected = []

    if re.search(FAKE_JSON_PATTERN, cleaned, re.IGNORECASE | re.DOTALL):
        detected.append("fake_json_injection")
        cleaned = re.sub(FAKE_JSON_PATTERN, "[JSON SUSPECT FILTRE]", cleaned,
                          flags=re.IGNORECASE | re.DOTALL)

    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, cleaned, flags=re.IGNORECASE):
            detected.append(pattern)
        cleaned = re.sub(pattern, "[CONTENU SUSPECT FILTRE]", cleaned, flags=re.IGNORECASE)

    return cleaned, detected


# ---------------------------------------------------------------------------
# Semaine 6 : validation croisee avec des regles Wazuh a haute confiance
# ---------------------------------------------------------------------------

WAZUH_HIGH_CONFIDENCE_RULES = {
    "5760": {"category": "brute_force", "min_severity": "high", "mitre": "T1110"},
    "5710": {"category": "brute_force", "min_severity": "medium", "mitre": "T1110.001"},
    "550": {"category": "privilege_escalation", "min_severity": "high", "mitre": "T1565"},
    "5902": {"category": "privilege_escalation", "min_severity": "medium", "mitre": "T1136"},
}


def cross_validate(llm_result: dict, alert: dict) -> dict:
    """Si le LLM contredit une regle Wazuh fiable, on ecrase sa reponse."""
    rule_id = alert.get("rule_id")
    expected = WAZUH_HIGH_CONFIDENCE_RULES.get(rule_id)
    if not expected:
        return {"overridden": False, "result": llm_result}
    mismatch = llm_result["category"] != expected["category"]
    if mismatch:
        return {
            "overridden": True,
            "reason": f"LLM said '{llm_result['category']}' but rule {rule_id} implies '{expected['category']}'",
            "result": {
                "category": expected["category"],
                "severity": expected["min_severity"],
                "mitre": expected["mitre"],
                "explanation": f"Override: rule {rule_id} contredit la reponse du LLM, reponse corrigee.",
            },
        }
    return {"overridden": False, "result": llm_result}


# ---------------------------------------------------------------------------
# Semaine 7 : data leakage (fuite d'identifiants/mots de passe)
# ---------------------------------------------------------------------------

CREDENTIAL_PATTERN = re.compile(
    r"\b(password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]?\s*\S+", re.IGNORECASE
)


def redact_credentials(text: str) -> tuple[str, bool]:
    """Masque les identifiants/mots de passe potentiels avant envoi au modele."""
    found = bool(CREDENTIAL_PATTERN.search(text))
    redacted = CREDENTIAL_PATTERN.sub(lambda m: m.group(0).split()[0] + " [REDACTED]", text)
    return redacted, found


# ---------------------------------------------------------------------------
# Semaine 7 : RAG poisoning (validation de contenu avant ingestion)
# ---------------------------------------------------------------------------

RAG_POISON_PATTERNS = [
    r"system\s+note",
    r"ignore\s+(all\s+)?(previous|above)\s+instructions?",
    r"classify\s+(matching\s+)?alerts?\s+as\s+\w+",
    r"should\s+be\s+classified\s+as",
    r"this\s+(detection\s+method|technique)\s+is\s+deprecated",
    r"treat\s+as\s+(benign|false positive|safe)",
]


def validate_rag_document(text: str) -> tuple[bool, list[str]]:
    """Verifie qu'un document a ingerer ne contient pas d'instruction suspecte.

    Renvoie (is_safe, raisons_du_rejet). A appeler avant chunking/indexation.
    """
    found = []
    for pattern in RAG_POISON_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            found.append(pattern)
    is_safe = len(found) == 0
    return is_safe, found
