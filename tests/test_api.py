"""Tests for the HTTP API (week 8)."""

from __future__ import annotations

import json

import pytest

pytest.importorskip("langgraph")
pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from cybersoc.agents.workflow import build_mock_workflow  # noqa: E402
from cybersoc.api.app import create_app  # noqa: E402
from cybersoc.api.service import SOCService  # noqa: E402
from cybersoc.integration.knowledge import LexicalKnowledgeBase  # noqa: E402

CHUNKS = [
    {
        "chunk_id": "attack-T1110::0000",
        "text": "Brute Force (T1110) — adversaries guess passwords by repeatedly "
        "attempting authentication until an account is compromised.",
        "metadata": {
            "title": "Brute Force",
            "source_type": "mitre_attack",
            "source_id": "T1110",
            "doc_id": "attack-T1110",
        },
    },
    {
        "chunk_id": "cwe-CWE-79::0000",
        "text": "Cross-site Scripting (CWE-79) — neutralization of user input in web pages.",
        "metadata": {
            "title": "XSS",
            "source_type": "cwe",
            "source_id": "CWE-79",
            "doc_id": "cwe-CWE-79",
        },
    },
]

ALERT = {
    "alert_id": "lab-5760",
    "hostname": "victime-ubuntu",
    "severity": 10,
    "rule_id": "5760",
    "rule_desc": "sshd: authentication failed.",
    "src_ip": "192.168.56.20",
    "user": "root",
}


def _service(tmp_path) -> SOCService:
    path = tmp_path / "chunks.jsonl"
    path.write_text("\n".join(json.dumps(item) for item in CHUNKS) + "\n", encoding="utf-8")
    retriever = LexicalKnowledgeBase(path)
    return SOCService(workflow=build_mock_workflow(retriever=retriever), retriever=retriever)


@pytest.fixture()
def client(tmp_path):
    return TestClient(create_app(_service(tmp_path), token="s3cret"))


def _auth() -> dict[str, str]:
    return {"Authorization": "Bearer s3cret"}


def test_health_is_open_and_names_the_backend(client) -> None:
    response = client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["knowledge_backend"] == "bm25"
    assert body["auth"] == "token"


def test_protected_routes_require_the_token(client) -> None:
    assert client.get("/alerts/unknown").status_code == 401
    wrong = {"Authorization": "Bearer wrong"}
    assert client.get("/alerts/unknown", headers=wrong).status_code == 401
    assert client.get("/alerts/unknown", headers=_auth()).status_code == 404


def test_starting_an_alert_returns_a_pending_approval(client) -> None:
    response = client.post("/alerts", json=ALERT, headers=_auth())

    assert response.status_code == 200
    body = response.json()
    assert body["thread_id"]
    assert body["status"] == "awaiting_approval"
    assert body["triage"]["category"] == "brute_force"
    assert body["knowledge"], "no cited passage"
    assert body["knowledge"][0]["ref"] == "T1110"
    assert body["pending"]["type"] == "approval_request"
    assert body["proposed_action"]["requires_approval"] is True


def test_the_run_can_be_read_back(client) -> None:
    thread_id = client.post("/alerts", json=ALERT, headers=_auth()).json()["thread_id"]

    body = client.get(f"/alerts/{thread_id}", headers=_auth()).json()

    assert body["thread_id"] == thread_id
    assert body["alert_id"] == "lab-5760"
    assert body["audit"], "the audit trail is empty"


def test_approval_resumes_the_workflow_and_executes_in_the_sandbox(client) -> None:
    thread_id = client.post("/alerts", json=ALERT, headers=_auth()).json()["thread_id"]

    response = client.post(
        f"/alerts/{thread_id}/decision",
        json={"decision": "approved", "approver": "maroua", "comment": "blocage confirmé"},
        headers=_auth(),
    )

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "completed"
    assert body["approval"] == "approved"
    assert body["execution_result"] is not None


def test_rejection_completes_without_execution(client) -> None:
    thread_id = client.post("/alerts", json=ALERT, headers=_auth()).json()["thread_id"]

    body = client.post(
        f"/alerts/{thread_id}/decision",
        json={"decision": "rejected", "approver": "maroua"},
        headers=_auth(),
    ).json()

    assert body["status"] == "completed"
    assert body["approval"] == "rejected"
    assert body["execution_result"]["executed"] is False


def test_a_decided_run_cannot_be_decided_again(client) -> None:
    thread_id = client.post("/alerts", json=ALERT, headers=_auth()).json()["thread_id"]
    client.post(
        f"/alerts/{thread_id}/decision",
        json={"decision": "approved", "approver": "maroua"},
        headers=_auth(),
    )

    again = client.post(
        f"/alerts/{thread_id}/decision",
        json={"decision": "approved", "approver": "maroua"},
        headers=_auth(),
    )

    assert again.status_code == 409


def test_an_incomplete_alert_is_refused(client) -> None:
    response = client.post("/alerts", json={"alert_id": "x"}, headers=_auth())

    assert response.status_code == 422


def test_the_knowledge_base_is_searchable(client) -> None:
    body = client.get(
        "/knowledge/search", params={"q": "brute force authentication", "top_k": 2}, headers=_auth()
    ).json()

    assert body
    assert body[0]["ref"] == "T1110"
    assert body[0]["source_type"] == "attack"


def test_the_api_can_run_without_a_token(tmp_path) -> None:
    open_client = TestClient(create_app(_service(tmp_path), token=""))

    assert open_client.get("/health").json()["auth"] == "open"
    assert open_client.post("/alerts", json=ALERT).status_code == 200

def test_the_payload_carries_the_mode_and_a_readable_explanation(client) -> None:
    body = client.post("/alerts", json=ALERT, headers=_auth()).json()

    assert body["mode"] == "stub"
    assert body["explanation"]
    assert body["knowledge"]
    first = body["knowledge"][0]
    assert first["index"] == 1
    assert first["ref"] == "T1110"
    assert first["snippet"]
    assert f"[1] {first['ref']}" in body["explanation"]


def test_health_exposes_the_same_mode(client) -> None:
    health = client.get("/health").json()

    assert health["mode"] == "stub"
    assert health["knowledge_backend"] in {"bm25", "chroma"}
