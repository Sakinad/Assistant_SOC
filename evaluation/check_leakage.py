#!/usr/bin/env python3
"""Cherche dans des alertes les mots qui revelent la reponse (type d'attaque, nom de malware ou d'exploit).

Une alerte qui contient deja ces mots est trop facile : le modele n'a qu'a les recopier, et le score
ne mesure plus sa capacite a analyser l'alerte. Le controle est approximatif (liste de mots ci-dessous,
a completer) : il ne remplace pas une relecture.

Exemples :
  python check_leakage.py                                  (jeux de test et donnees d'entrainement)
  python check_leakage.py data/alerts_cyber.jsonl --show   (liste les alertes concernees)
"""
import argparse
import json
import re
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
TERMS = {
    "brute_force": [r"brute[- ]?force", r"password spray", r"credential (guessing|stuffing)", r"patator"],
    "port_scan": [r"port[- ]?scan", r"syn scan", r"nmap", r"scanning probe", r"port_scan", r"scan::"],
    "sql_injection": [r"sql injection", r"sqli", r"sqlmap", r"injection", r"sql syntax"],
    "phishing": [r"phishing", r"smishing", r"spear"],
    "ransomware": [r"ransomware", r"ransom", r"lockbit", r"blackcat", r"akira", r"royal\b", r"conti\b", r"hive\b"],
    "data_exfiltration": [r"exfiltrat", r"dns tunnel"],
    "privilege_escalation": [r"privilege escalation", r"uac bypass", r"dirty ?pipe", r"pwnkit", r"baron samedit", r"escalat"],
    "benign": [r"benign", r"legitimate", r"routine", r"normal traffic"],
}
DEFAULT_FILES = ["data/alerts_cyber.jsonl", "data/alerts_soc_logs.jsonl", "data/finetune/train.jsonl"]


def fields(rec):
    meta = rec.get("meta", {})
    return rec.get("alert") or meta.get("alert") or "", rec.get("category") or meta.get("category")


def hits(category, text):
    low = text.lower()
    return [p for p in TERMS.get(category, []) if re.search(p, low)]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*", help="fichiers .jsonl (champ alert et category)")
    ap.add_argument("--show", action="store_true", help="affiche chaque alerte concernee")
    args = ap.parse_args()
    for f in args.files or [str(HERE / x) for x in DEFAULT_FILES]:
        path = Path(f)
        if not path.exists():
            print(f"[!] fichier absent : {path}")
            continue
        recs = [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]
        flagged, per_cat, total = [], Counter(), Counter()
        for i, r in enumerate(recs, 1):
            text, cat = fields(r)
            total[cat] += 1
            h = hits(cat, text)
            if h:
                per_cat[cat] += 1
                flagged.append((r.get("id", f"#{i}"), cat, h, text))
        print(f"\n{path.name} : {len(flagged)} / {len(recs)} alertes contiennent un terme révélateur ({len(flagged) / max(1, len(recs)):.1%})")
        for cat in total:
            if per_cat[cat]:
                print(f"   {cat:22s} {per_cat[cat]:3d} / {total[cat]}")
        if args.show or len(flagged) <= 15:
            for rid, cat, h, text in flagged[:60]:
                print(f"   - {rid} [{cat}] termes : {', '.join(h)}" + (f"\n       {text[:160]}" if args.show else ""))


if __name__ == "__main__":
    main()
