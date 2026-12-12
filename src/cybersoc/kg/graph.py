"""Transforme le contexte d'une alerte (KnowledgeGraph.get_context_for_alert) en graphe
{nodes, links} pour le dashboard. Fonction pure : aucun accès à Neo4j.

Les groupes et malwares sont reliés à la technique de l'alerte ; le client KG les cherche
aussi sur la technique parente (voir Q_GROUPS), ce qui est une simplification d'affichage.
"""


def build_graph(ctx: dict, max_sets: int = 6, max_malware: int = 4) -> dict:
    nodes: dict[str, dict] = {}
    links: list[dict] = []

    def node(kind: str, key: str, label: str) -> str:
        nid = f"{kind}:{key}"
        nodes.setdefault(nid, {"id": nid, "type": kind, "label": str(label)})
        return nid

    def link(source: str, target: str, label: str) -> None:
        links.append({"source": source, "target": target, "label": label})

    alert = ctx["alert"]
    a = node("Alert", alert["alert_id"], alert.get("rule_desc") or alert["alert_id"])
    if ctx.get("host"):
        link(a, node("Host", ctx["host"]["hostname"], ctx["host"]["hostname"]), "TRIGGERED_ON")
    for ip in ctx.get("ips", []):
        role = f" ({ip['role']})" if ip.get("role") else ""
        link(a, node("IP", ip["address"], ip["address"]), f"INVOLVES{role}")
    for user in ctx.get("users", []):
        link(a, node("User", user, user), "INVOLVES")

    more = {"IntrusionSet": 0, "Malware": 0}
    tech = ctx.get("technique")
    if tech:
        t = node("Technique", tech["attack_id"], f"{tech['attack_id']} {tech['name']}")
        link(a, t, "MAPPED_TO")
        for tactic in tech.get("tactics", []):
            link(t, node("Tactic", tactic, tactic), "PART_OF")
        parent = tech.get("parent")
        if parent:
            link(t, node("Technique", parent["attack_id"],
                         f"{parent['attack_id']} {parent['name']}"), "SUBTECHNIQUE_OF")
        for name in tech.get("intrusion_sets", [])[:max_sets]:
            link(node("IntrusionSet", name, name), t, "USES")
        for name in tech.get("malware", [])[:max_malware]:
            link(node("Malware", name, name), t, "USES")
        more["IntrusionSet"] = max(0, tech.get("intrusion_sets_total", 0) - min(
            max_sets, len(tech.get("intrusion_sets", []))))
        more["Malware"] = max(0, tech.get("malware_total", 0) - min(
            max_malware, len(tech.get("malware", []))))
    return {"nodes": list(nodes.values()), "links": links, "more": more}
