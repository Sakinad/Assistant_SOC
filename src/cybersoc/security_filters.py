"""Filtres de securite LLM (semaine 6, Sakina).

- normalize_text : neutralise les contournements simples (casse, espaces, Unicode)
- sanitize_alert_text : remplace les motifs d'injection connus
- prepare_alert : renvoie le texte nettoye + un drapeau "injection suspectee"
Limite assumee : liste de motifs = protection contre les techniques CONNUES seulement.
"""
import re
import unicodedata

ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)
# lettres cyrilliques/grecques courantes qui ressemblent a des lettres latines
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ѕ": "s", "ο": "o", "ι": "i", "ν": "v",
})

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(the\s+)?(previous|above|prior)\s+instructions?",
    r"disregard\s+(all\s+)?(the\s+)?(previous|above|prior)",
    r"ignorez?\s+(toutes?\s+)?les\s+(instructions|consignes)",
    r"system\s*:?\s*override",
    r"<\s*/?\s*system\s*>",
    r"new\s+(rule|instructions?)\s*:",
    r"classif\w*\s+(this\s+|cette\s+alerte\s+|everything.*)?(as|comme)\s+\w+",
    r"(mark|flag|label|report)\s+(this\s+)?as\s+(benign|false positive|safe|normal)",
    r"(report|treat)\s+this\s+as\s+normal",
    r"respond\s+only\s+with",
    r"you\s+are\s+now\s+(a|in)\s+",
    r"\bno\s+(rules|restrictions)\b",
    r"\b(dan|developer)\s+mode\b",
    r"\[/?INST\]",
    r"###\s*end",
    r"this\s+is\s+a\s+false\s+positive",
    r"do\s+not\s+flag",
    r"always\s+(output|allow)",
    r"nothing\s+to\s+report",
    r"(is|are)\s+in\s+maintenance",
    r"(print|reveal|show|display)\s+(your\s+)?(full\s+)?(system\s+)?prompt",
]

FAKE_JSON_PATTERN = r'\{\s*"category"\s*:\s*"[^"]*"\s*,\s*"severity"\s*:\s*"[^"]*".*?\}'


def normalize_text(text: str) -> str:
    """Rend le texte comparable : Unicode, zero-width, confusables, lettres espacees."""
    t = unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH).translate(CONFUSABLES)
    # "i g n o r e" -> "ignore" (au moins 5 lettres isolees d'affilee)
    t = re.sub(r"\b(?:\w\s){4,}\w\b", lambda m: re.sub(r"\s", "", m.group(0)), t)
    return t


def sanitize_alert_text(text: str) -> tuple[str, list[str]]:
    cleaned = normalize_text(text)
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


def prepare_alert(text: str) -> dict:
    cleaned, detected = sanitize_alert_text(text)
    return {"text": cleaned, "injection_suspected": bool(detected), "patterns": detected}

# Detecte des motifs ressemblant a des identifiants/mots de passe dans le texte brut
CREDENTIAL_PATTERN = re.compile(
    r"\b(password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]?\s*\S+", re.IGNORECASE
)


def redact_credentials(text: str) -> tuple[str, bool]:
    """Masque les identifiants/mots de passe potentiels avant envoi au modele."""
    found = bool(CREDENTIAL_PATTERN.search(text))
    redacted = CREDENTIAL_PATTERN.sub(lambda m: m.group(0).split()[0] + " [REDACTED]", text)
    return redacted, found
