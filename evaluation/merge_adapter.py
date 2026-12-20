#!/usr/bin/env python3
"""Fusionne un adaptateur LoRA dans le modele de base et enregistre un modele Hugging Face complet.

vLLM charge alors ce dossier comme n'importe quel modele (pas besoin de gerer l'adaptateur).
A utiliser avec l'adaptateur LoRA FP16 (qwen2.5-3b_lora16_1ep).

Exemple :
  python merge_adapter.py --model Qwen/Qwen2.5-3B-Instruct \
      --adapter /content/drive/MyDrive/cybersoc/adapters/qwen2.5-3b_lora16_1ep/adapter --out /content/merged_lora16
"""
import argparse


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default="Qwen/Qwen2.5-3B-Instruct")
    ap.add_argument("--adapter", required=True, help="dossier de l'adaptateur LoRA (sous-dossier adapter)")
    ap.add_argument("--out", required=True, help="dossier de sortie du modele fusionne")
    args = ap.parse_args()

    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer

    tok = AutoTokenizer.from_pretrained(args.model)
    try:
        model = AutoModelForCausalLM.from_pretrained(args.model, dtype=torch.float16, device_map="auto")
    except TypeError:  # anciennes versions de transformers
        model = AutoModelForCausalLM.from_pretrained(args.model, torch_dtype=torch.float16, device_map="auto")
    model = model.half()
    model = PeftModel.from_pretrained(model, args.adapter).merge_and_unload()
    model.save_pretrained(args.out, safe_serialization=True)
    tok.save_pretrained(args.out)
    print(f"Modele fusionne enregistre dans {args.out}")


if __name__ == "__main__":
    main()
