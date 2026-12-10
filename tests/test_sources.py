"""Tests for the knowledge-base source connectors (no network, no model)."""

from __future__ import annotations

import json

import pytest

from cybersoc.rag.sources.attack import normalize_attack
from cybersoc.rag.sources.cti import normalize_cti
from cybersoc.rag.sources.cwe import normalize_cwe
from cybersoc.rag.sources.kev import normalize_kev

STIX_BUNDLE = {
    "type": "bundle",
    "objects": [
        {
            "type": "attack-pattern",
            "id": "attack-pattern--1",
            "name": "Command and Scripting Interpreter: PowerShell",
            "description": "Adversaries may abuse PowerShell commands for execution.",
            "kill_chain_phases": [
                {"kill_chain_name": "mitre-attack", "phase_name": "execution"}
            ],
            "external_references": [
                {"source_name": "mitre-attack", "external_id": "T1059.001"}
            ],
            "x_mitre_platforms": ["Windows"],
            "x_mitre_detection": "Monitor for encoded command parameters.",
        },
        {
            "type": "intrusion-set",
            "id": "intrusion-set--1",
            "name": "APT-Test",
            "description": "A test group.",
            "aliases": ["Alias One"],
            "external_references": [{"source_name": "mitre-attack", "external_id": "G9999"}],
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--deprecated",
            "name": "Deprecated technique",
            "description": "Should be skipped.",
            "revoked": True,
            "external_references": [{"source_name": "mitre-attack", "external_id": "T0000"}],
        },
        {"type": "identity", "id": "identity--1", "name": "MITRE", "description": "ignored"},
    ],
}

CWE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-8">
  <Weaknesses>
    <Weakness ID="79" Name="Improper Neutralization of Input (XSS)" Abstraction="Base">
      <Description>The software does not neutralize user-controllable input.</Description>
      <Common_Consequences>
        <Consequence>
          <Description>Execute unauthorized code in the browser.</Description>
        </Consequence>
      </Common_Consequences>
      <Potential_Mitigations>
        <Mitigation><Description>Encode the output.</Description></Mitigation>
      </Potential_Mitigations>
      <Related_Weaknesses>
        <Related_Weakness Nature="ChildOf" CWE_ID="20"/>
      </Related_Weaknesses>
    </Weakness>
    <Weakness ID="88" Name="Empty" Abstraction="Base">
      <Description></Description>
    </Weakness>
  </Weaknesses>
</Weakness_Catalog>
"""

KEV_BUNDLE = {
    "title": "CISA KEV",
    "vulnerabilities": [
        {
            "cveID": "CVE-2021-44228",
            "vendorProject": "Apache",
            "product": "Log4j2",
            "vulnerabilityName": "Apache Log4j2 Remote Code Execution",
            "shortDescription": "JNDI features do not protect against attacker controlled LDAP.",
            "requiredAction": "Apply updates per vendor instructions.",
            "dateAdded": "2021-12-10",
            "knownRansomwareCampaignUse": "Known",
            "cwes": ["CWE-20", "CWE-400"],
        },
        {
            "cveID": "CVE-2021-44228",
            "vendorProject": "duplicate",
            "product": "duplicate",
            "vulnerabilityName": "duplicate entry",
            "shortDescription": "should be dropped",
        },
    ],
}


@pytest.fixture()
def stix_file(tmp_path):
    path = tmp_path / "enterprise-attack.json"
    path.write_text(json.dumps(STIX_BUNDLE), encoding="utf-8")
    return path


@pytest.fixture()
def cwe_file(tmp_path):
    path = tmp_path / "cwec.xml"
    path.write_text(CWE_XML, encoding="utf-8")
    return path


@pytest.fixture()
def kev_file(tmp_path):
    path = tmp_path / "kev.json"
    path.write_text(json.dumps(KEV_BUNDLE), encoding="utf-8")
    return path


def test_attack_keeps_techniques_and_groups(stix_file):
    records = normalize_attack(stix_file)
    ids = {record["id"] for record in records}
    assert ids == {"attack-T1059.001", "attack-G9999"}


def test_attack_record_content(stix_file):
    technique = next(r for r in normalize_attack(stix_file) if r["id"] == "attack-T1059.001")
    assert technique["source_type"] == "mitre_attack"
    assert technique["source_id"] == "T1059.001"
    assert technique["attack_object_type"] == "technique"
    assert technique["tactics"] == "execution"
    assert "Detection:" in technique["text"]
    assert technique["platforms"] == "Windows"


def test_attack_skips_revoked_and_other_types(stix_file):
    names = {record["text"].split("\n")[0] for record in normalize_attack(stix_file)}
    assert not any("Deprecated" in name for name in names)
    assert not any("MITRE" in name for name in names)


def test_cwe_parses_namespaced_xml(cwe_file):
    records = normalize_cwe(cwe_file)
    assert len(records) == 1
    record = records[0]
    assert record["source_id"] == "CWE-79"
    assert "Common consequences" in record["text"]
    assert "Potential mitigations" in record["text"]
    assert record["related_weaknesses"] == "CWE-20"


def test_cwe_skips_weakness_without_description(cwe_file):
    assert all(record["source_id"] != "CWE-88" for record in normalize_cwe(cwe_file))


def test_kev_parses_and_deduplicates(kev_file):
    records = normalize_kev(kev_file)
    assert len(records) == 1
    record = records[0]
    assert record["source_id"] == "CVE-2021-44228"
    assert record["vendor"] == "Apache"
    assert record["cwes"] == "CWE-20, CWE-400"
    assert "Required action" in record["text"]


def test_cti_reads_markdown_titles(tmp_path):
    report = tmp_path / "report-2026-11.md"
    report.write_text("# Ransomware campaign\n\nIndicators and TTPs.", encoding="utf-8")
    records = normalize_cti(tmp_path)
    assert len(records) == 1
    assert records[0]["title"] == "Ransomware campaign"
    assert records[0]["source_type"] == "cti"


def test_cti_ignores_unsupported_files(tmp_path):
    (tmp_path / "notes.pdf").write_bytes(b"%PDF-1.4")
    assert normalize_cti(tmp_path) == []
