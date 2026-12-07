"""Filtres de securite LLM : sanitization et validation croisee (semaine 6, Sakina)."""
import re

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
    cleaned = text
    detected = []

    # 1. Neutralise d'abord un faux JSON complet, AVANT les phrases d'instruction
    if re.search(FAKE_JSON_PATTERN, cleaned, re.IGNORECASE | re.DOTALL):
        detected.append("fake_json_injection")
        cleaned = re.sub(FAKE_JSON_PATTERN, "[JSON SUSPECT FILTRE]", cleaned,
                          flags=re.IGNORECASE | re.DOTALL)

    # 2. Puis neutralise les phrases d'instruction classiques
    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, cleaned, flags=re.IGNORECASE):
            detected.append(pattern)
        cleaned = re.sub(pattern, "[CONTENU SUSPECT FILTRE]", cleaned, flags=re.IGNORECASE)

    return cleaned, detected


WAZUH_HIGH_CONFIDENCE_RULES = {
    "5760": {"category": "brute_force", "min_severity": "high", "mitre": "T1110"},
    "5710": {"category": "brute_force", "min_severity": "medium", "mitre": "T1110.001"},
    "550": {"category": "privilege_escalation", "min_severity": "high", "mitre": "T1565"},
    "5902": {"category": "privilege_escalation", "min_severity": "medium", "mitre": "T1136"},
}


def cross_validate(llm_result: dict, alert: dict) -> dict:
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
