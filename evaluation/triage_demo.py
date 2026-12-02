#!/usr/bin/env python3
"""Teste le modele de triage d'alertes SOC (Qwen2.5-3B + adaptateur LoRA) sur une ou plusieurs alertes.

Par defaut (--precision fp16), le modele de base est charge en FP16 et l'adaptateur LoRA (entraine en FP16)
est fusionne dedans. Pour l'ancien adaptateur QLoRA, utiliser --precision nf4 (modele de base en 4 bits).
Necessite un GPU (Google Colab ou Kaggle). Fichiers a avoir dans le meme dossier : ce script et evaluate.py.

Exemples :
  python triage_demo.py --adapter /content/drive/MyDrive/qwen2.5-3b_lora16_1ep/adapter \
      --alert "15 failed SSH logins from 203.0.113.9 on host web-01 within 2 minutes, then a successful login as root."
  python triage_demo.py --adapter <dossier_adapter> --file mes_alertes.jsonl      (champ "alert" de chaque ligne)
  python triage_demo.py --mock --alert "test"                                     (sans GPU, pour tester le script)

Sortie : un JSON par alerte {"category", "severity", "mitre", "explanation", "json_valide"}.
"""
import argparse
import json

from evaluate import SYSTEM_PROMPT, MockModel, alert_prompt, parse_alert


def triage(model, alert_text):
    """Renvoie le triage (dict) d'une alerte donnee sous forme de texte."""
    raw, _, _ = model.generate(SYSTEM_PROMPT, alert_prompt(alert_text), 150)
    p = parse_alert(raw)
    return {"category": p["category"], "severity": p["severity"], "mitre": p["mitre"],
            "explanation": p["explanation"], "json_valide": p["format_ok"]}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default="Qwen/Qwen2.5-3B-Instruct", help="modele de base (Hugging Face)")
    ap.add_argument("--adapter", help="dossier de l'adaptateur LoRA (sous-dossier adapter)")
    ap.add_argument("--precision", choices=["fp16", "nf4"], default="fp16",
                    help="fp16 pour l'adaptateur LoRA FP16 (recommande), nf4 pour l'ancien adaptateur QLoRA")
    ap.add_argument("--alert", help="texte d'une alerte")
    ap.add_argument("--file", help="fichier .jsonl avec un champ \"alert\" par ligne")
    ap.add_argument("--mock", action="store_true", help="faux modele, sans GPU")
    args = ap.parse_args()
    if not (args.alert or args.file):
        ap.error("donnez --alert ou --file")
    if not args.mock and not args.adapter:
        ap.error("--adapter est obligatoire (sauf avec --mock)")

    alerts = [args.alert] if args.alert else [json.loads(l)["alert"] for l in open(args.file, encoding="utf-8") if l.strip()]
    if args.mock:
        model = MockModel()
    else:
        from evaluate import HFModel
        model = HFModel(args.model, args.adapter, merge=(args.precision == "fp16"), load_4bit=(args.precision == "nf4"))
    for text in alerts:
        print(json.dumps(triage(model, text), ensure_ascii=False))


if __name__ == "__main__":
    main()
