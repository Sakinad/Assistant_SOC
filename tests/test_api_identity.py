"""Approver identity and undo through the API (week 7)."""
from __future__ import annotations

import pytest

pytest.importorskip("langgraph")
pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from cybersoc.agents.factory import build_soc_workflow  # noqa: E402
from cybersoc.agents.mocks import MockRetriever  # noqa: E402
from cybersoc.api.app import create_app, parse_users  # noqa: E402
from cybersoc.api.service import SOCService  # noqa: E402

ALERT = {"alert_id": "lab-5760", "hostname": "victime-ubuntu", "severity": 10, "rule_id": "5760",
         "rule_desc": "sshd: authentication failed.", "src_ip": "192.168.56.20", "user": "root"}
USERS = {"tok-chayma": "chayma", "tok-intern": "intern"}


def client(*, users=None, token="", env=None):
    assembly = build_soc_workflow(env or {}, retriever=MockRetriever())
    service = SOCService(workflow=assembly.workflow, retriever=MockRetriever(),
                         warnings=assembly.warnings, components=assembly.info)
    return TestClient(create_app(service, token=token, users=users))


def auth(name):
    return {"Authorization": f"Bearer tok-{name}"}


def start(c, headers=None):
    response = c.post("/alerts", json=ALERT, headers=headers or {})
    assert response.status_code == 200, response.text
    return response.json()["thread_id"]


def approval_entry(body):
    return next(e for e in body["audit"] if e["agent_name"] == "approval")["output"]


# -- authentication modes ------------------------------------------------------------------
def test_users_mode_requires_a_known_token():
    c = client(users=USERS)
    assert c.post("/alerts", json=ALERT).status_code == 401
    assert c.post("/alerts", json=ALERT, headers={"Authorization": "Bearer nope"}).status_code == 401
    assert c.post("/alerts", json=ALERT, headers=auth("chayma")).status_code == 200


def test_health_reports_the_mode_and_the_fallbacks():
    health = client(users=USERS).get("/health").json()
    assert health["auth"] == "users" and health["approver_source"] == "authenticated_user"
    assert health["components"]["graph"] == "mock" and health["warnings"]
    legacy = client(token="shared").get("/health").json()
    assert legacy["auth"] == "token" and legacy["approver_source"] == "request_body"
    assert client().get("/health").json()["auth"] == "open"


def test_parse_users_rejects_malformed_entries():
    assert parse_users("a:chayma, b:sakina") == {"a": "chayma", "b": "sakina"}
    assert parse_users("") == {}
    for bad in ("justatoken", "t:", "t:bad name", "t:../x"):
        with pytest.raises(ValueError):
            parse_users(bad)


# -- the approver is the authenticated user -------------------------------------------------
def test_approver_is_taken_from_the_token_not_the_body():
    c = client(users=USERS)
    thread = start(c, auth("chayma"))
    response = c.post(f"/alerts/{thread}/decision", json={"decision": "approved"}, headers=auth("chayma"))
    assert response.status_code == 200
    assert approval_entry(response.json())["approver"] == "chayma"


def test_impersonation_is_refused_and_the_alert_stays_pending():
    c = client(users=USERS)
    thread = start(c, auth("intern"))
    response = c.post(f"/alerts/{thread}/decision",
                      json={"decision": "approved", "approver": "chayma"}, headers=auth("intern"))
    assert response.status_code == 403
    assert c.get(f"/alerts/{thread}", headers=auth("intern")).json()["status"] == "awaiting_approval"


def test_naming_yourself_in_the_body_is_accepted():
    c = client(users=USERS)
    thread = start(c, auth("chayma"))
    ok = c.post(f"/alerts/{thread}/decision",
                json={"decision": "rejected", "approver": "chayma"}, headers=auth("chayma"))
    assert ok.status_code == 200 and approval_entry(ok.json())["approver"] == "chayma"


def test_legacy_mode_still_needs_a_declared_approver():
    c = client(token="shared")
    headers = {"Authorization": "Bearer shared"}
    thread = start(c, headers)
    assert c.post(f"/alerts/{thread}/decision", json={"decision": "approved"}, headers=headers).status_code == 422
    done = c.post(f"/alerts/{thread}/decision", json={"decision": "approved", "approver": "maroua"}, headers=headers)
    assert done.status_code == 200 and approval_entry(done.json())["approver"] == "maroua"


def test_allowlist_still_blocks_an_authenticated_but_unauthorized_user():
    c = client(users=USERS, env={"CYBERSOC_APPROVERS": "chayma"})
    thread = start(c, auth("intern"))
    body = c.post(f"/alerts/{thread}/decision", json={"decision": "approved"}, headers=auth("intern")).json()
    assert body["approval"] is None or approval_entry(body)["decision"] == "rejected"
    assert body["execution_result"]["status"] != "applied"


# -- undo -----------------------------------------------------------------------------------
def test_undo_reverts_an_applied_action_and_records_who():
    c = client(users=USERS)
    thread = start(c, auth("chayma"))
    c.post(f"/alerts/{thread}/decision", json={"decision": "approved"}, headers=auth("chayma"))
    undone = c.post(f"/alerts/{thread}/undo", json={"reason": "false positive"}, headers=auth("chayma"))
    assert undone.status_code == 200
    body = undone.json()
    assert body["execution_result"]["undone"] is True and body["undo_record_id"]
    assert any(e["agent_name"] == "undo" and e["input"]["actor"] == "chayma" for e in body["audit"])
    assert c.post(f"/alerts/{thread}/undo", json={}, headers=auth("chayma")).status_code == 409   # twice


def test_undo_needs_a_named_user():
    c = client(token="shared")
    headers = {"Authorization": "Bearer shared"}
    thread = start(c, headers)
    c.post(f"/alerts/{thread}/decision", json={"decision": "approved", "approver": "x"}, headers=headers)
    assert c.post(f"/alerts/{thread}/undo", json={}, headers=headers).status_code == 403
    assert client().post("/alerts/x/undo", json={}).status_code == 403


def test_undo_unknown_thread_and_nothing_executed():
    c = client(users=USERS)
    assert c.post("/alerts/unknown/undo", json={}, headers=auth("chayma")).status_code == 404
    thread = start(c, auth("chayma"))                       # still waiting for approval
    assert c.post(f"/alerts/{thread}/undo", json={}, headers=auth("chayma")).status_code == 409


def test_undo_by_an_unauthorized_user_is_forbidden():
    c = client(users=USERS, env={"CYBERSOC_APPROVERS": "chayma"})
    thread = start(c, auth("chayma"))
    c.post(f"/alerts/{thread}/decision", json={"decision": "approved"}, headers=auth("chayma"))
    assert c.post(f"/alerts/{thread}/undo", json={}, headers=auth("intern")).status_code == 403
