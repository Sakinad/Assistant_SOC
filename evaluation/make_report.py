#!/usr/bin/env python3
"""Genere les figures et le document de resultats SLM (semaine 8) a partir des fichiers de results/.

Ecrit :
  docs/figures/fig1_qwen_vs_phi.png ... fig6_entrainement.png
  docs/resultats_slm.md   (tableaux, figures, limites, commandes de reproduction)

Tous les chiffres viennent de results/ : rien n'est saisi a la main. Un fichier de resultats absent
donne un message et la figure ou le tableau correspondant est ignore.

Usage : python evaluation/make_report.py
(necessite matplotlib : pip install matplotlib ; aucun GPU)
"""
import argparse
import json
import math
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
C1, C2, C3, C4 = "#4C78A8", "#F58518", "#54A24B", "#B279A2"
DATASETS = [("alerts_cyber", "alerts_cyber"), ("alerts_soc_logs", "alerts_soc_logs")]
TAGS = {"qwen": "qwen2.5-3b_fp16_v2", "phi": "phi3.5-mini_fp16_v2", "lora": "qwen2.5-3b_lora16_1ep_v2",
        "int8": "qwen2.5-3b_int8_v2", "nf4": "qwen2.5-3b_nf4_v2"}
SPEED = [("FP16", "qwen2.5-3b_fp16"), ("INT8", "qwen2.5-3b_int8"), ("INT4 (NF4)", "qwen2.5-3b_nf4")]


# ---------------------------------------------------------------- lecture
def load(path):
    return json.load(open(path, encoding="utf-8")) if Path(path).exists() else None


def load_preds(path):
    if not Path(path).exists():
        return None
    return [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]


def alert(res, ds):
    return ((res or {}).get("alerts") or {}).get(ds)


def pc(x, d=1):
    return "—" if x is None else f"{x * 100:.{d}f} %"


def md_table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out) + "\n"


def mcnemar_p(b, c):
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)


def correct(p, metric):
    if p["task"] == "mcq":
        return p["gold"] == p["pred"]
    if metric == "category":
        return p["gold_category"] == p["pred_category"]
    if metric == "severity":
        return p["gold_severity"] == p["pred_severity"]
    return p["pred_mitre"].split(".")[0] in p["gold_mitre"]


def significance(rdir, tag_a, tag_b):
    """Lignes (jeu, critere, A seul, B seul, p) du test exact de McNemar."""
    pa, pb = load_preds(rdir / f"benchmark_{tag_a}_predictions.jsonl"), load_preds(rdir / f"benchmark_{tag_b}_predictions.jsonl")
    if not (pa and pb):
        return []
    rows = []
    for ds in sorted({p["dataset"] for p in pa}):
        metrics = [("réponse", "mcq")] if ds == "qa_cyber" else [("catégorie", "category"), ("sévérité", "severity"), ("technique MITRE", "mitre")]
        for label, m in metrics:
            da = {p["id"]: correct(p, m) for p in pa if p["dataset"] == ds}
            db = {p["id"]: correct(p, m) for p in pb if p["dataset"] == ds}
            ids = [i for i in da if i in db]
            a_only = sum(da[i] and not db[i] for i in ids)
            b_only = sum(db[i] and not da[i] for i in ids)
            p = mcnemar_p(a_only, b_only)
            rows.append((ds, label, a_only, b_only, f"{p:.3f}" + (" (significatif)" if p < 0.05 else "")))
    return rows


# ---------------------------------------------------------------- tracé
def grouped_bars(ax, labels, series, scale=100.0, fmt="{:.0f}", ylabel=None, ylim=None):
    n = len(series)
    w = 0.8 / n
    for i, (name, vals, cis, color) in enumerate(series):
        for j, v in enumerate(vals):
            x = j - 0.4 + w * (i + 0.5)
            if v is None:
                ax.text(x, 1, "n/d", ha="center", fontsize=7, color="gray")
                continue
            ax.bar(x, v * scale, w, color=color, label=name if j == 0 else None)
            top = v * scale
            ci = cis[j] if cis else None
            if ci:
                ax.errorbar(x, v * scale, yerr=[[v * scale - ci[0] * scale], [ci[1] * scale - v * scale]],
                            color="black", capsize=3, lw=1)
                top = ci[1] * scale
            ax.text(x, top + (ylim[1] if ylim else max(1, top)) * 0.015, fmt.format(v * scale), ha="center", fontsize=8)
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, fontsize=8)
    if ylabel:
        ax.set_ylabel(ylabel)
    if ylim:
        ax.set_ylim(*ylim)
    ax.spines[["top", "right"]].set_visible(False)


def save(fig, path):
    fig.tight_layout()
    fig.savefig(path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    print("figure :", path)
    return path


def fig_qwen_phi(R, fdir):
    q, p = R["qwen"], R["phi"]
    if not (q and p):
        print("[!] fig1 ignorée : résultats Qwen ou Phi (_v2) absents")
        return None
    labels, sa, sb, ca, cb = ["QCM"], [q["mcq"]["accuracy"]], [p["mcq"]["accuracy"]], [q["mcq"].get("accuracy_ci95")], [p["mcq"].get("accuracy_ci95")]
    for ds, nice in DATASETS:
        a, b = alert(q, ds), alert(p, ds)
        if a and b:
            labels += [f"Catégorie\n{nice}", f"Technique MITRE\n{nice}"]
            sa += [a["category_accuracy"], a["mitre_accuracy"]]
            sb += [b["category_accuracy"], b["mitre_accuracy"]]
            ca += [a.get("category_accuracy_ci95"), None]
            cb += [b.get("category_accuracy_ci95"), None]
    fig, axes = plt.subplots(1, 3, figsize=(14, 4.4), gridspec_kw={"width_ratios": [3.2, 1, 1]})
    grouped_bars(axes[0], labels, [("Qwen2.5-3B", sa, ca, C1), ("Phi-3.5-mini", sb, cb, C2)], ylabel="Bonnes réponses (%)", ylim=(0, 112))
    axes[0].set_title("Qualité (barres d'erreur : intervalle de confiance à 95 %)", fontsize=9)
    axes[0].legend(fontsize=8, loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=2, frameon=False)
    lat = [(alert(q, "alerts_cyber") or {}).get("latency", {}).get("mean_s"), (alert(p, "alerts_cyber") or {}).get("latency", {}).get("mean_s")]
    for ax, vals, title, fmt in ((axes[1], lat, "Latence moyenne\npar alerte (s)", "{:.1f}"),
                                 (axes[2], [q.get("vram_after_load_gb"), p.get("vram_after_load_gb")], "Mémoire GPU après\nchargement (Go)", "{:.1f}")):
        ax.bar([0, 1], [v or 0 for v in vals], color=[C1, C2], width=0.6)
        for i, v in enumerate(vals):
            ax.text(i, (v or 0) * 1.02, fmt.format(v or 0), ha="center", fontsize=9)
        ax.set_xticks([0, 1])
        ax.set_xticklabels(["Qwen", "Phi"])
        ax.set_title(title, fontsize=9)
        ax.spines[["top", "right"]].set_visible(False)
    fig.suptitle("Qwen2.5-3B contre Phi-3.5-mini (FP16, Tesla T4)", fontsize=11)
    return save(fig, fdir / "fig1_qwen_vs_phi.png")


def fig_base_vs_ft(R, fdir):
    b, f = R["qwen"], R["lora"]
    if not (b and f):
        print("[!] fig2 ignorée : résultats Base ou LoRA FP16 (_v2) absents")
        return None
    labels, sb, sf, cb, cf = ["QCM"], [b["mcq"]["accuracy"]], [f["mcq"]["accuracy"]], [b["mcq"].get("accuracy_ci95")], [f["mcq"].get("accuracy_ci95")]
    hall_l, hb, hf = [], [], []
    for ds, nice in DATASETS:
        x, y = alert(b, ds), alert(f, ds)
        if x and y:
            for key, name in (("category", "catégorie"), ("severity", "sévérité"), ("mitre", "MITRE")):
                labels.append(f"{nice}\n{name}")
                sb.append(x[f"{key}_accuracy"])
                sf.append(y[f"{key}_accuracy"])
                cb.append(x.get("category_accuracy_ci95") if key == "category" else None)
                cf.append(y.get("category_accuracy_ci95") if key == "category" else None)
            hall_l.append(nice)
            hb.append(x["hallucination_rate"])
            hf.append(y["hallucination_rate"])
    fig, axes = plt.subplots(1, 2, figsize=(14, 4.6), gridspec_kw={"width_ratios": [4, 1.3]})
    grouped_bars(axes[0], labels, [("Qwen2.5-3B de base", sb, cb, C1), ("Qwen2.5-3B + LoRA FP16", sf, cf, C3)], ylabel="Bonnes réponses (%)", ylim=(0, 112))
    axes[0].set_title("Qualité (barres d'erreur sur la catégorie : intervalle de confiance à 95 %)", fontsize=9)
    axes[0].legend(fontsize=8, loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=2, frameon=False)
    grouped_bars(axes[1], hall_l, [("Base", hb, None, C1), ("LoRA FP16", hf, None, C3)], ylabel="Taux (%)", ylim=(0, max(30, max(hb + hf) * 100 * 1.3 if hb + hf else 30)))
    axes[1].set_title("Hallucination\n(technique MITRE inexistante ou entité inventée)", fontsize=9)
    axes[1].legend(fontsize=8)
    fig.suptitle("Modèle de base contre modèle fine-tuné (FP16, jeux de test corrigés)", fontsize=11)
    return save(fig, fdir / "fig2_base_vs_finetune.png")


def fig_optim(rdir, R, fdir):
    sp = [(n, load(rdir / f"speed_{t}.json")) for n, t in SPEED]
    sp = [(n, s) for n, s in sp if s]
    if not sp:
        print("[!] fig3 ignorée : aucun fichier speed_*.json")
        return None
    names = [n for n, _ in sp]
    fig, axes = plt.subplots(1, 3, figsize=(14, 4.4), gridspec_kw={"width_ratios": [1, 1.4, 1.6]})
    vr = [s["vram_after_load_gb"] for _, s in sp]
    axes[0].bar(range(len(sp)), vr, color=[C1, C2, C3][:len(sp)], width=0.6)
    for i, v in enumerate(vr):
        axes[0].text(i, v * 1.02, f"{v:.1f}", ha="center", fontsize=9)
    axes[0].set_xticks(range(len(sp)))
    axes[0].set_xticklabels(names)
    axes[0].set_title("Mémoire GPU après chargement (Go)", fontsize=9)
    grouped_bars(axes[1], names, [("avec KV cache", [s["modes"]["kv_cache"]["tokens_per_s"] for _, s in sp], None, "#444444"),
                                  ("sans KV cache", [s["modes"]["no_kv_cache"]["tokens_per_s"] for _, s in sp], None, "#BBBBBB")],
                 scale=1, fmt="{:.1f}", ylabel="Tokens par seconde", ylim=(0, max(s["modes"]["kv_cache"]["tokens_per_s"] for _, s in sp) * 1.25))
    axes[1].set_title("Vitesse de génération (1 requête)", fontsize=9)
    axes[1].legend(fontsize=8)
    qual = [("INT4 (NF4)", R["nf4"]), ("INT8", R["int8"]), ("FP16", R["qwen"])]
    qual = [(n, r) for n, r in qual if r]
    if qual:
        labs = ["QCM"] + [f"Catégorie\n{nice}" for ds, nice in DATASETS if alert(qual[0][1], ds)]
        cols = {"FP16": C1, "INT8": C2, "INT4 (NF4)": C3}
        series = []
        for n, r in sorted(qual, key=lambda t: ["FP16", "INT8", "INT4 (NF4)"].index(t[0])):
            vals = [r["mcq"]["accuracy"]] + [alert(r, ds)["category_accuracy"] for ds, _ in DATASETS if alert(qual[0][1], ds)]
            series.append((n, vals, None, cols[n]))
        grouped_bars(axes[2], labs, series, ylabel="Bonnes réponses (%)", ylim=(0, 112))
        axes[2].legend(fontsize=8, loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=3, frameon=False)
    axes[2].set_title("Qualité selon la précision", fontsize=9)
    for ax in axes:
        ax.spines[["top", "right"]].set_visible(False)
    fig.suptitle("Optimisation : précision (FP16, INT8, INT4) et KV cache (Qwen2.5-3B de base, Tesla T4)", fontsize=11)
    return save(fig, fdir / "fig3_optimisation.png")


def pick_vllm(rdir, kind, cache):
    """Prefere les mesures 'alertes toutes différentes' ; sinon celles à alertes répétées."""
    for prefix, unique in (("lora16_unique_", True), ("lora16_", False)):
        r = load(rdir / f"vllm_{prefix}{kind}_cache_{cache}.json")
        if r:
            return r, unique
    return None, False


def fig_vllm(rdir, fdir):
    off, uniq = pick_vllm(rdir, "default", "off")
    on, _ = pick_vllm(rdir, "default", "on")
    if not off:
        print("[!] fig4 ignorée : aucun fichier vllm_*.json")
        return None, False
    hf = load(rdir / "benchmark_qwen2.5-3b_fp16.json") or load(rdir / "avant_correction" / "benchmark_qwen2.5-3b_fp16.json")
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.4))
    lv = sorted(off["levels"], key=int)
    xs = [int(c) for c in lv]
    axes[0].plot(xs, [off["levels"][c]["tokens_per_s_total"] for c in lv], "o-", color=C1, label="vLLM, sans cache de préfixes")
    if on:
        axes[0].plot(xs, [on["levels"][c]["tokens_per_s_total"] for c in lv if c in on["levels"]], "s--", color=C3, label="vLLM, avec cache de préfixes")
    if hf and hf.get("throughput"):
        hx = [int(k.split("_")[1]) for k in hf["throughput"]]
        axes[0].plot(hx, [v["tokens_per_s"] for v in hf["throughput"].values()], "^:", color=C2, label="Hugging Face (génération par lots, modèle de base)")
    axes[0].set_xlabel("Requêtes simultanées")
    axes[0].set_ylabel("Tokens par seconde (total)")
    axes[0].set_title("Débit", fontsize=10)
    axes[0].legend(fontsize=8)
    axes[1].plot(xs, [off["levels"][c]["ttft_p50_s"] for c in lv], "o-", color=C1, label="TTFT médian (p50)")
    axes[1].plot(xs, [off["levels"][c]["ttft_p95_s"] for c in lv], "o--", color=C2, label="TTFT p95")
    axes[1].set_xlabel("Requêtes simultanées")
    axes[1].set_ylabel("Secondes")
    axes[1].set_title("Délai avant le premier token (vLLM, sans cache)", fontsize=10)
    axes[1].legend(fontsize=8)
    for ax in axes:
        ax.set_xticks(xs)
        ax.spines[["top", "right"]].set_visible(False)
        ax.grid(alpha=0.3)
    fig.suptitle("vLLM sur Tesla T4 : effet du nombre de requêtes simultanées" + ("" if uniq else " (alertes répétées)"), fontsize=11)
    return save(fig, fdir / "fig4_vllm_concurrence.png"), uniq


def fig_cache(rdir, fdir):
    runs = {}
    for kind in ("default", "longprefix"):
        for cache in ("off", "on"):
            runs[(kind, cache)], uniq = pick_vllm(rdir, kind, cache)
    if not all(runs.values()):
        print("[!] fig5 ignorée : il manque des fichiers vllm_*_cache_on/off.json")
        return None, False
    uniq = bool(load(rdir / "vllm_lora16_unique_default_cache_on.json"))
    top = max(runs[("default", "on")]["levels"], key=int)
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.4))
    labels = ["Prompt actuel", "Consignes longues\ncommunes"]
    for ax, key, title, fmt in ((axes[0], "alerts_per_s", f"Alertes traitées par seconde\n({top} requêtes simultanées)", "{:.1f}"),
                                (axes[1], "ttft_p50_s", f"Délai avant le premier token, médiane (s)\n({top} requêtes simultanées)", "{:.2f}")):
        series = [("sans cache", [runs[(k, "off")]["levels"][top][key] for k in ("default", "longprefix")], None, C4),
                  ("avec cache", [runs[(k, "on")]["levels"][top][key] for k in ("default", "longprefix")], None, C3)]
        grouped_bars(ax, labels, series, scale=1, fmt=fmt, ylim=(0, max(v for s in series for v in s[1]) * 1.25))
        ax.set_title(title, fontsize=9)
        ax.legend(fontsize=8)
    fig.suptitle("Cache de préfixes de vLLM" + (" (chaque requête est différente dès le début de l'alerte)" if uniq else " (alertes répétées : résultats favorables au cache)"), fontsize=10)
    return save(fig, fdir / "fig5_cache_prefixes.png"), uniq


def fig_training(rdir, fdir):
    curves = []
    for label, name, color in (("QLoRA INT4, 3 époques", "finetune_qwen2.5-3b_qlora.json", C2), ("LoRA FP16, 1 époque", "finetune_qwen2.5-3b_lora16_1ep.json", C3)):
        d = load(rdir / name)
        if d and d.get("log_history"):
            curves.append((label, d, color))
    if not curves:
        print("[!] fig6 ignorée : aucun fichier finetune_*.json")
        return None
    fig, ax = plt.subplots(figsize=(8, 4.4))
    for label, d, color in curves:
        tr = [(l["step"], l["loss"]) for l in d["log_history"] if "loss" in l]
        ev = [(l["step"], l["eval_loss"]) for l in d["log_history"] if "eval_loss" in l]
        ax.plot([s for s, _ in tr], [v for _, v in tr], "-", color=color, label=f"{label} : perte d'entraînement")
        ax.plot([s for s, _ in ev], [v for _, v in ev], "D", color=color, markersize=8, label=f"{label} : perte de validation")
    ax.set_yscale("log")
    ax.set_xlabel("Étape d'entraînement")
    ax.set_ylabel("Perte (échelle logarithmique)")
    ax.set_title("Courbes d'entraînement : la perte de validation ne suit pas celle d'entraînement", fontsize=10)
    ax.legend(fontsize=8)
    ax.grid(alpha=0.3)
    ax.spines[["top", "right"]].set_visible(False)
    return save(fig, fdir / "fig6_entrainement.png")


# ---------------------------------------------------------------- document
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results-dir", type=Path, default=ROOT / "results")
    ap.add_argument("--docs-dir", type=Path, default=ROOT / "docs")
    args = ap.parse_args()
    rdir, ddir = args.results_dir, args.docs_dir
    fdir = ddir / "figures"
    fdir.mkdir(parents=True, exist_ok=True)
    R = {k: load(rdir / f"benchmark_{t}.json") for k, t in TAGS.items()}
    for k, t in TAGS.items():
        if not R[k]:
            print(f"[!] résultats absents : benchmark_{t}.json")

    f1 = fig_qwen_phi(R, fdir)
    f2 = fig_base_vs_ft(R, fdir)
    f3 = fig_optim(rdir, R, fdir)
    f4, uniq4 = fig_vllm(rdir, fdir)
    f5, uniq5 = fig_cache(rdir, fdir)
    f6 = fig_training(rdir, fdir)

    L = ["# Résultats : modèles de langage compacts (SLM), fine-tuning, optimisation et serving", "",
         "*Document généré par `evaluation/make_report.py` à partir des fichiers de `results/` : ne pas le modifier à la main, relancer le script.*", "",
         "Partie « SLM et optimisation » du projet : comparaison de Qwen2.5-3B-Instruct et Phi-3.5-mini-Instruct, fine-tuning LoRA, "
         "quantification (FP16, INT8, INT4), KV cache et serving avec vLLM. GPU : Tesla T4 (Google Colab). Décodage déterministe.", ""]

    # --- données
    L += ["## 1. Données", "",
          md_table(["Rôle", "Jeu", "Taille", "Provenance"],
                   [("Test", "`qa_cyber.jsonl`", "30 QCM", "rédigé avec l'aide d'un assistant IA, puis relu"),
                    ("Test", "`alerts_cyber.jsonl`", "40 alertes (8 catégories × 5)", "rédigé avec l'aide d'un assistant IA, puis relu ; corrigé (réponse non visible dans le texte)"),
                    ("Test", "`alerts_soc_logs.jsonl`", "40 alertes", "fourni par Sakina (flux réseau et journaux) ; corrigé"),
                    ("Choix du modèle", "`alerts_val.jsonl`", "120 alertes", "généré par script, formulations inédites"),
                    ("Entraînement", "`data/finetune/train.jsonl`", "1 200 exemples", "généré par script à partir de 64 gabarits"),
                    ("Validation", "`data/finetune/val.jsonl`", "120 exemples", "16 gabarits jamais vus à l'entraînement")]),
          "Aucune alerte de test n'apparaît dans les données d'entraînement ni de validation (contrôle de similarité). Les jeux de test ont été corrigés "
          "après la découverte d'alertes dont le texte contenait déjà la réponse (voir `evaluation/README.md`, « Correction méthodologique »).", ""]

    # --- Qwen vs Phi
    L += ["## 2. Qwen2.5-3B contre Phi-3.5-mini", ""]
    q, p = R["qwen"], R["phi"]
    if q and p:
        rows = [("QCM : accuracy", pc(q["mcq"]["accuracy"]), pc(p["mcq"]["accuracy"]))]
        for ds, nice in DATASETS:
            a, b = alert(q, ds), alert(p, ds)
            if a and b:
                rows += [(f"{nice} : catégorie", pc(a["category_accuracy"]), pc(b["category_accuracy"])),
                         (f"{nice} : sévérité", pc(a["severity_accuracy"]), pc(b["severity_accuracy"])),
                         (f"{nice} : technique MITRE", pc(a["mitre_accuracy"]), pc(b["mitre_accuracy"])),
                         (f"{nice} : hallucination", pc(a["hallucination_rate"]), pc(b["hallucination_rate"])),
                         (f"{nice} : latence moyenne par alerte (s)", a["latency"]["mean_s"], b["latency"]["mean_s"])]
        rows += [("Mémoire GPU après chargement (Go)", q["vram_after_load_gb"], p["vram_after_load_gb"])]
        L += [md_table(["Mesure", "Qwen2.5-3B", "Phi-3.5-mini"], rows)]
        if f1:
            L += [f"![Qwen contre Phi](figures/{f1.name})", ""]
        sig = significance(rdir, TAGS["qwen"], TAGS["phi"])
        if sig:
            L += ["Écarts de bonnes réponses : test exact de McNemar (Qwen contre Phi).", "",
                  md_table(["Jeu", "Critère", "Qwen seul", "Phi seul", "p-value"], sig)]
    else:
        L += ["*Résultats absents (`benchmark_*_v2`).*", ""]

    # --- base vs fine-tuné
    L += ["## 3. Modèle de base contre modèle fine-tuné (LoRA FP16, 1 époque)", ""]
    b, f = R["qwen"], R["lora"]
    if b and f:
        rows = [("QCM : accuracy", pc(b["mcq"]["accuracy"]), pc(f["mcq"]["accuracy"]))]
        for ds, nice in DATASETS:
            x, y = alert(b, ds), alert(f, ds)
            if x and y:
                for key, name in (("category", "catégorie"), ("severity", "sévérité"), ("mitre", "technique MITRE")):
                    rows.append((f"{nice} : {name}", pc(x[f"{key}_accuracy"]), pc(y[f"{key}_accuracy"])))
                rows.append((f"{nice} : hallucination", pc(x["hallucination_rate"]), pc(y["hallucination_rate"])))
        L += [md_table(["Mesure", "Base", "Fine-tuné"], rows)]
        if f2:
            L += [f"![Base contre fine-tuné](figures/{f2.name})", ""]
        sig = significance(rdir, TAGS["qwen"], TAGS["lora"])
        if sig:
            L += ["Test exact de McNemar (Base contre Fine-tuné) : une p-value inférieure à 0,05 indique un écart peu probablement dû au hasard.", "",
                  md_table(["Jeu", "Critère", "Base seul", "Fine-tuné seul", "p-value"], sig)]
        L += ["La sévérité est une convention propre à chaque jeu : le modèle a appris celle de nos données d'entraînement, qui diffère de celle de `alerts_soc_logs`. "
              "Une baisse de sévérité sur ce jeu n'est donc pas forcément un défaut du modèle.", ""]
    else:
        L += ["*Résultats absents (`benchmark_*_v2`).*", ""]

    # --- entraînement
    L += ["## 4. Entraînement", ""]
    ft = [(n, load(rdir / n)) for n in ("finetune_qwen2.5-3b_qlora.json", "finetune_qwen2.5-3b_lora16_1ep.json")]
    ft = [(n, d) for n, d in ft if d]
    if ft:
        L += [md_table(["Méthode", "Époques", "Taux d'apprentissage", "Rang LoRA", "Durée (min)", "Mémoire GPU pic (Go)", "Perte de validation"],
                       [(d.get("method"), d.get("epochs"), d.get("lr"), d.get("lora", {}).get("r"), d.get("train_time_min"), d.get("peak_vram_gb"),
                         d.get("eval_loss_by_epoch")) for _, d in ft])]
    if f6:
        L += [f"![Courbes d'entraînement](figures/{f6.name})", ""]
    L += ["La perte d'entraînement devient très faible alors que celle de validation reste élevée : le modèle mémorise les formulations des gabarits (données synthétiques). "
          "C'est une limite de notre jeu d'entraînement.", ""]

    # --- optimisation
    L += ["## 5. Optimisation : précision et KV cache", ""]
    rows = []
    for name, tag in SPEED:
        s = load(rdir / f"speed_{tag}.json")
        if s:
            k, nk = s["modes"]["kv_cache"], s["modes"]["no_kv_cache"]
            rows.append((name, s["vram_after_load_gb"], k["ttft_s"], k["tokens_per_s"], nk["tokens_per_s"], f"× {s['kv_cache_speedup']}",
                         f"{s['kv_cache_equal_outputs']['identical']} / {s['kv_cache_equal_outputs']['checked']}"))
    if rows:
        L += [md_table(["Précision", "VRAM après chargement (Go)", "TTFT (s)", "Tokens/s avec KV cache", "Tokens/s sans KV cache", "Gain du KV cache", "Sorties identiques"], rows)]
        if f3:
            L += [f"![Optimisation](figures/{f3.name})", ""]
        L += ["Avec bitsandbytes sur Tesla T4, la quantification réduit la mémoire mais ne rend pas la génération plus rapide. "
              "Le KV cache accélère la génération sans changer le texte (sauf de rares divergences numériques en INT8).", ""]
    att = [(n, load(rdir / f"speed_qwen2.5-3b_lora16_1ep_{n}.json")) for n in ("sdpa", "eager")]
    att = [(n, s) for n, s in att if s]
    if att:
        L += ["Attention optimisée de PyTorch (`sdpa`) contre attention standard (`eager`), LoRA FP16 fusionné :", "",
              md_table(["Implémentation", "Tokens/s (avec KV cache)", "VRAM pic (Go)"], [(n, s["modes"]["kv_cache"]["tokens_per_s"], s["modes"]["kv_cache"]["peak_vram_gb"]) for n, s in att])]

    # --- vLLM
    L += ["## 6. Serving avec vLLM", ""]
    off, u = pick_vllm(rdir, "default", "off")
    on, _ = pick_vllm(rdir, "default", "on")
    if off:
        rows = []
        for c in sorted(off["levels"], key=int):
            a = off["levels"][c]
            b2 = on["levels"].get(c) if on else None
            rows.append((c, a["ttft_p50_s"], a["ttft_p95_s"], a["latency_mean_s"], a["tokens_per_s_total"], a["alerts_per_s"],
                         b2["alerts_per_s"] if b2 else "—"))
        L += [("Alertes toutes différentes." if u else "Mêmes alertes à chaque niveau (résultats à lire avec prudence)."),
              md_table(["Requêtes simultanées", "TTFT p50 (s)", "TTFT p95 (s)", "Latence moy. (s)", "Tokens/s (total)", "Alertes/s", "Alertes/s avec cache"], rows)]
        if f4:
            L += [f"![vLLM : concurrence](figures/{f4.name})", ""]
    if f5:
        L += ["Effet du cache de préfixes :", f"![Cache de préfixes](figures/{f5.name})", "",
              "Avec le prompt actuel, la partie commune du début est trop courte pour être réutilisée ; le cache n'aide que si de longues consignes identiques précèdent l'alerte.", ""]
    be = rdir / "vllm_attention_backend.txt"
    if be.exists():
        txt = be.read_text(encoding="utf-8", errors="ignore")
        tri = [l.strip() for l in txt.splitlines() if "TRITON" in l]
        fa = [l.strip() for l in txt.splitlines() if "FlashAttention 2" in l]
        if tri or fa:
            L += ["Backend d'attention choisi par vLLM sur Tesla T4 : " + ("Triton (`TRITON_ATTN`)" if tri else "voir journal") +
                  ". FlashAttention 2 n'est pas disponible sur cette carte (capacité de calcul 7.5 ; il faut 8 ou plus).", ""]

    # --- limites et reproduction
    L += ["## 7. Limites", "",
          "- Jeux de test petits (30 QCM, 40 alertes par jeu) : les intervalles de confiance sont larges et beaucoup d'écarts ne sont pas significatifs.",
          "- Une seule exécution par configuration, sur un GPU partagé dont les performances varient d'une session à l'autre.",
          "- Données d'entraînement synthétiques (gabarits) ; jeux de test rédigés avec l'aide d'un assistant IA ; un contrôle de fuite a corrigé des alertes dont le texte contenait la réponse, mais il reste approximatif.",
          "- La mesure d'hallucination ne couvre que les techniques MITRE inexistantes et les entités inventées (IP, CVE, noms de machines), pas les erreurs de raisonnement dans l'explication.",
          "- Résultats valables pour une Tesla T4 et bitsandbytes ; d'autres GPU ou méthodes de quantification peuvent donner d'autres vitesses.", "",
          "## 8. Reproduire", "",
          "Voir `evaluation/README.md` (installation, notebooks Colab et commandes). Régénérer ce document : `python evaluation/make_report.py`.", ""]
    out = ddir / "resultats_slm.md"
    out.write_text("\n".join(L), encoding="utf-8")
    print(f"\nDocument écrit dans {out}")


if __name__ == "__main__":
    main()
