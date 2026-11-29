"""Knowledge-base source connectors (week 2).

Each module exposes ``normalize(path) -> list[dict]`` returning records of the
form ``{"id", "text", "source_type", "title", ...}`` that feed the chunker.

Sources:

* :mod:`cybersoc.rag.sources.attack` — MITRE ATT&CK Enterprise (STIX 2.1)
* :mod:`cybersoc.rag.sources.cwe`    — MITRE CWE catalogue (XML)
* :mod:`cybersoc.rag.sources.kev`    — CISA Known Exploited Vulnerabilities (CVE)
* :mod:`cybersoc.rag.sources.cti`    — local threat-intelligence reports
"""

from cybersoc.rag.sources.attack import normalize_attack
from cybersoc.rag.sources.cti import normalize_cti
from cybersoc.rag.sources.cwe import normalize_cwe
from cybersoc.rag.sources.kev import normalize_kev

__all__ = ["normalize_attack", "normalize_cti", "normalize_cwe", "normalize_kev"]
