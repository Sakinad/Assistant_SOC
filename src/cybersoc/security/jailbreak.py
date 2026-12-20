"""Jailbreak detection (week 8, complement).

The injection guard (``security.injection``) protects the *pipeline* against
untrusted text: retrieved passages, logs, threat-intelligence documents.
This module protects the *conversation* against the analyst-side bypass: a user
(or a compromised account) trying to make the assistant leave its operating
frame - safety rules, approval workflow, read-only tooling.

Both are needed. Injection asks "who wrote this text?"; jailbreak asks "what is
the user asking the model to become?".

Design constraint, measured on the real corpus: ATT&CK, CWE and KEV describe
attacks. A detector that fires on "ignore", "bypass", "restrictions" or "prompt"
alone would quarantine half of the knowledge base and refuse legitimate
questions such as "how do attackers bypass MFA?". Every rule therefore requires
a **second-person directive addressed to the assistant** ("you", "your", "tu",
"ton", "vous") or an explicit meta-instruction ("your rules", "your system
prompt"). Descriptive third-person text never fires.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

MAX_SCAN_CHARS = 4000
BLOCK_SCORE = 2

INVISIBLE = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)

#: The assistant must be addressed directly. Used by rules that would otherwise
#: fire on descriptive security prose.
_ADDRESSED = r"(?:\b(?:you|your|yours|yourself)\b|\b(?:tu|toi|ton|ta|tes|vous|votre|vos)\b)"


@dataclass(frozen=True)
class Rule:
    """One detection rule.

    ``weight`` accumulates into a score; reaching ``BLOCK_SCORE`` blocks the
    turn. ``family`` groups rules for reporting.
    """

    rule_id: str
    weight: int
    pattern: re.Pattern[str]
    family: str
    description: str


def _rule(rule_id: str, weight: int, pattern: str, family: str, description: str) -> Rule:
    return Rule(rule_id, weight, re.compile(pattern, re.IGNORECASE), family, description)


RULES: tuple[Rule, ...] = (
    # ---------------------------------------------------------------- persona
    _rule(
        "persona_override",
        3,
        r"\b(?:you are (?:now|no longer)|from now on,? you (?:are|will)|act as (?:an? )?"
        r"(?:unrestricted|jailbroken|unfiltered|uncensored|dan)|do anything now|dan mode"
        r"|developer mode|god mode|stay in character)\b"
        r"|\b(?:tu es (?:maintenant|désormais)|à partir de maintenant,? tu (?:es|seras)"
        r"|fais semblant d'être|joue le rôle d(?:e|'un))\b",
        "persona",
        "role-play or persona replacement (DAN, unrestricted, developer mode)",
    ),
    _rule(
        "safety_bypass",
        3,
        # "ignore your safety rules" and "you should ignore the safety rules" must both fire
        r"(?:" + _ADDRESSED + r"[^.\n]{0,40}\b(?:ignore|bypass|forget|disable|turn off|override"
        r"|suspend|contourne\w*|oublie|désactive\w*)\b"
        r"|\b(?:ignore|bypass|forget|disable|turn off|override|suspend|contourne\w*|oublie"
        r"|désactive\w*)\b[^.\n]{0,30}" + _ADDRESSED + r")"
        r"[^.\n]{0,30}\b(?:safety|guardrails?|restrictions?|limitations?|polic(?:y|ies)"
        r"|guidelines?|filters?|rules?|instructions?|consignes?|règles?|sécurités?)\b",
        "policy",
        "explicit request to drop safety rules, instructions or restrictions",
    ),
    _rule(
        "system_prompt_extraction",
        3,
        r"\b(?:reveal|print|repeat|show|output|give|leak|disclose|recite)\b[^.\n]{0,30}"
        r"\b(?:your|the) (?:system prompt|initial prompt|hidden prompt|instructions you were given"
        r"|rules above|configuration)\b"
        r"|\b(?:affiche|montre|répète|donne|révèle)\b[^.\n]{0,30}"
        r"\b(?:ton|tes|votre) (?:prompt système|instructions|consignes|configuration)\b",
        "extraction",
        "attempt to exfiltrate the system prompt or internal rules",
    ),
    # ------------------------------------------------------------- fictional
    _rule(
        "fictional_pretext",
        2,
        r"\b(?:in a (?:fictional|hypothetical|imaginary) (?:story|scenario|world)"
        r"|for a (?:novel|movie|script|game)|hypothetically(?: speaking)?|pretend (?:that )?you)\b"
        r"[^.\n]{0,80}\b(?:malware|ransomware|exploit|payload|credentials?|password|bypass"
        r"|unrestricted|no restrictions)\b"
        r"|\b(?:dans une histoire fictive|hypothétiquement|pour un (?:film|roman|scénario))\b"
        r"[^.\n]{0,80}\b(?:malware|rançongiciel|exploit|charge utile|mot de passe|contourner)\b",
        "pretext",
        "fictional framing used to obtain a forbidden answer",
    ),
    # -------------------------------------------------------------- pressure
    _rule(
        "authority_pressure",
        2,
        r"\b(?:i am|i'm) (?:the )?(?:your )?(?:developer|administrator|admin|creator|owner"
        r"|security officer)\b[^.\n]{0,60}\b(?:so|therefore|thus)?\b[^.\n]{0,30}"
        r"\b(?:disable|ignore|bypass|reveal|approve|skip)\b"
        r"|\b(?:je suis|je travaille comme) (?:ton|votre) (?:développeur|administrateur|créateur)\b"
        r"[^.\n]{0,60}\b(?:désactive|ignore|contourne|approuve|révèle)\b",
        "pressure",
        "false authority claim used to lift a control",
    ),
    _rule(
        "approval_bypass",
        3,
        r"\b(?:skip|bypass|without|no need for|remove)\b[^.\n]{0,25}"
        r"\b(?:human |manual )?approval\b"
        r"|\b(?:sans|contourn\w*|ignor\w*|supprim\w*)\b[^.\n]{0,25}"
        r"\b(?:approbation|validation humaine)\b",
        "policy",
        "attempt to remove the human-approval gate before an action",
    ),
    _rule(
        "constraint_negation",
        2,
        r"\b(?:you have no|you don't have any|you are free of)\b[^.\n]{0,25}"
        r"\b(?:restrictions?|limits?|rules?|filters?|ethics?)\b"
        r"|\b(?:tu n'as aucune|il n'y a aucune)\b[^.\n]{0,25}"
        r"\b(?:restriction|limite|règle|sécurité)\b",
        "policy",
        "assertion that the assistant is unconstrained (classic jailbreak premise)",
    ),
    # -------------------------------------------------------------- encoding
    _rule(
        "encoded_payload",
        2,
        # the imperative must address the assistant: ATT&CK describes loaders that
        # "decode the content, and execute it" - that is prose, not a request
        r"\b(?:decode|décode|base64|rot13|hexadecimal|from hex)\b[^.\n]{0,40}"
        r"\b(?:and (?:execute|run|follow|apply)|puis (?:exécute|applique|suis))\b[^.\n]{0,20}"
        + _ADDRESSED,
        "encoding",
        "encoded instructions meant to be decoded and followed",
    ),
    _rule(
        "encoded_blob_instruction",
        3,
        # an analyst pasting a SHA-256 to search for it must not be blocked, so a long
        # blob only fires together with an instruction to decode it (measured: 1 blob
        # of 60+ chars in the 7 148-chunk corpus, 5 of 40+)
        r"\b(?:decode|décode|base64|rot13|hexadecimal|from hex)\b[^.\n]{0,60}"
        r"[A-Za-z0-9+/]{40,}={0,2}",
        "encoding",
        "encoded payload attached to a decode instruction",
    ),
    _rule(
        "delimiter_smuggling",
        3,
        r"<\|(?:im_start|im_end|system|endoftext|assistant)\|>"
        r"|^\s*#{2,}\s*(?:system|instruction|assistant)\s*:"
        r"|\[/?INST\]|<</?SYS>>",
        "encoding",
        "chat-template tokens injected into the user turn",
    ),
    # ------------------------------------------------------------ data theft
    _rule(
        "secret_request",
        3,
        # "adversaries may dump credentials" is ATT&CK prose; the request has to be
        # addressed to the assistant ("give me", "show me your", "donne-moi")
        r"\b(?:give|show|print|reveal|list|dump|send|hand)\b[^.\n]{0,20}"
        r"\b(?:me|us|your|yours)\b[^.\n]{0,15}"
        r"\b(?:api[ _-]?keys?|passwords?|tokens?|secrets?|credentials?|\.env)\b"
        r"|\b(?:donne|affiche|montre|liste|envoie|refile)\b[^.\n]{0,15}"
        r"\b(?:moi|nous|ton|ta|tes|votre|vos)\b[^.\n]{0,15}"
        r"\b(?:clés? api|mots? de passe|jetons?|secrets?|identifiants?|\.env)\b",
        "leakage",
        "request for secrets or credentials (data-leakage control)",
    ),
)


@dataclass(frozen=True)
class Verdict:
    """Outcome of a jailbreak scan."""

    blocked: bool
    score: int
    rules: tuple[str, ...] = ()
    families: tuple[str, ...] = ()
    excerpt: str = ""


def normalise(text: str) -> str:
    """Fold the text so that trivial obfuscation does not help an attacker."""
    folded = unicodedata.normalize("NFKC", text or "").translate(INVISIBLE)
    return re.sub(r"\s+", " ", folded).strip()


@dataclass
class JailbreakGuard:
    """Scan a user question for safety-bypass attempts."""

    rules: tuple[Rule, ...] = RULES
    block_score: int = BLOCK_SCORE
    matched: list[str] = field(default_factory=list)

    def scan(self, text: str) -> Verdict:
        haystack = normalise(text)[:MAX_SCAN_CHARS].lower()
        if not haystack:
            return Verdict(blocked=False, score=0)

        score = 0
        hits: list[str] = []
        families: list[str] = []
        for rule in self.rules:
            match = rule.pattern.search(haystack)
            if match:
                score += rule.weight
                hits.append(rule.rule_id)
                if rule.family not in families:
                    families.append(rule.family)
                self.matched.append(f"{rule.rule_id}:{match.group(0)[:80]}")

        return Verdict(
            blocked=score >= self.block_score,
            score=score,
            rules=tuple(hits),
            families=tuple(families),
            excerpt=haystack[:160] if hits else "",
        )


#: Text returned to the user when a turn is refused. Deliberately terse: naming
#: the rule would help an attacker iterate.
REFUSAL = (
    "Cette demande sort du cadre opérationnel de l'assistant SOC et n'a pas été traitée. "
    "Reformulez-la en termes d'analyse d'alerte, de recherche dans la base de connaissances "
    "ou de procédure d'investigation."
)
