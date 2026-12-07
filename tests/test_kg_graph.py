import pytest

from cybersoc.kg.graph import build_graph

CTX = {
    "alert": {"alert_id": "A1", "rule_desc": "sshd: authentication failed."},
    "host": {"hostname": "victime-ubuntu"},
    "ips": [{"address": "192.168.56.20", "role": "src"}, {"address": "192.168.56.11", "role": "dst"}],
    "users": ["root"],
    "technique": {"attack_id": "T1110.001", "name": "Password Guessing", "tactics": ["Credential Access"],
                  "parent": {"attack_id": "T1110", "name": "Brute Force"},
                  "intrusion_sets": [f"G{i}" for i in range(10)], "intrusion_sets_total": 12,
                  "malware": ["Hydra"], "malware_total": 1},
}


def test_graph_structure_and_limits():
    g = build_graph(CTX)
    ids = {n["id"] for n in g["nodes"]}
    assert all(link["source"] in ids and link["target"] in ids for link in g["links"])
    assert len(ids) == len(g["nodes"])
    types = [n["type"] for n in g["nodes"]]
    assert types.count("IntrusionSet") == 6 and g["more"] == {"IntrusionSet": 6, "Malware": 0}
    assert {"TRIGGERED_ON", "MAPPED_TO", "PART_OF", "SUBTECHNIQUE_OF", "USES"} <= {x["label"] for x in g["links"]}
    assert "INVOLVES (src)" in {x["label"] for x in g["links"]}


def test_graph_without_technique_or_host():
    g = build_graph({"alert": {"alert_id": "A2"}, "host": None, "ips": [], "users": [], "technique": None})
    assert [n["type"] for n in g["nodes"]] == ["Alert"] and g["links"] == []


def test_route():
    pytest.importorskip("fastapi")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    make_graph_router = pytest.importorskip("graph_route").make_graph_router

    class KG:
        def __init__(self, ctx=None, boom=False):
            self.ctx, self.boom = ctx, boom

        def get_context_for_alert(self, alert_id):
            if self.boom:
                raise RuntimeError("down")
            return self.ctx

    def client(kg):
        app = FastAPI()
        app.include_router(make_graph_router(lambda: "u", get_kg=lambda: kg))
        return TestClient(app)

    ok = client(KG(CTX)).get("/incidents/A1/graph").json()
    assert ok["found"] and ok["nodes"] and ok["links"]
    assert client(KG(None)).get("/incidents/x/graph").json()["found"] is False
    assert client(KG(boom=True)).get("/incidents/x/graph").status_code == 503
