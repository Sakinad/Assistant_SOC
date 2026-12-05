"""Week 7 (S7) — freeze what a run depends on: prompts, datasets, models.

An accuracy number is only interpretable with the exact prompt, the exact data
and the exact weights behind it. This script collects those three identities,
writes them to ``results/llmops_manifest.json`` (versioned) and registers them in
MLflow under the ``cybersoc-llmops`` experiment.

    python scripts/llmops_snapshot.py
    python scripts/llmops_snapshot.py --no-mlflow
    python scripts/llmops_snapshot.py --dtype nf4 --quantization 4bit --revision <sha>

Prompts living in Python code (the agents, owned by Chayma) are fingerprinted
read-only: nothing in their files is modified.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

DEFAULT_OUT = PROJECT_ROOT / "results" / "llmops_manifest.json"
EXPERIMENT = "cybersoc-llmops"

#: Files the evaluation actually depends on.
DEFAULT_DATASETS = (
    "results/week2_eval_seed.jsonl",
    "results/week5_retrieval_snapshot.json",
    "results/week5_four_configs_summary.json",
)


def prompt_inventory() -> list[dict[str, Any]]:
    """Versioned prompts from the registry plus the agents' in-code prompts."""
    from cybersoc.llmops.prompts import fingerprint, list_prompts

    entries = [prompt.to_dict() for prompt in list_prompts()]
    for entry in entries:  # keep the manifest free of machine-specific paths
        path = entry.get("path")
        if path:
            try:
                entry["path"] = Path(path).resolve().relative_to(PROJECT_ROOT).as_posix()
            except ValueError:
                pass

    try:  # read-only: the agents belong to Chayma, we only fingerprint them
        from cybersoc.agents import triage

        entries.append(
            {
                "name": "triage_system",
                "version": getattr(triage, "PROMPT_VERSION", "unversioned"),
                "label": f"triage_system@{getattr(triage, 'PROMPT_VERSION', 'unversioned')}",
                "sha256": fingerprint(triage.SYSTEM_PROMPT),
                "path": "src/cybersoc/agents/triage.py",
                "description": "Prompt de triage (constante Python, non deplacee).",
            }
        )
    except Exception as exc:  # pragma: no cover - optional dependency chain
        entries.append({"name": "triage_system", "error": f"{type(exc).__name__}: {exc}"})

    return entries


def dataset_inventory() -> dict[str, Any]:
    """Fingerprint the evaluation material, skipping missing files explicitly."""
    from cybersoc.llmops.datasets import build_manifest, manifest_digest

    present = [PROJECT_ROOT / path for path in DEFAULT_DATASETS if (PROJECT_ROOT / path).is_file()]
    missing = [path for path in DEFAULT_DATASETS if not (PROJECT_ROOT / path).is_file()]
    manifest = build_manifest(present, root=PROJECT_ROOT)
    manifest["missing"] = missing
    manifest["digest"] = manifest_digest(manifest)
    return manifest


def model_inventory(dtype: str, quantization: str | None, revision: str) -> dict[str, Any]:
    """Describe the SLM and the embedder with the numeric format actually used."""
    from cybersoc.config import get_settings
    from cybersoc.llmops.models import describe_embedder, describe_model

    settings = get_settings()
    slm = describe_model(
        settings.slm_model_id,
        revision=revision,
        dtype=dtype,
        quantization=quantization,
    )
    embedder = describe_embedder(settings.embedding_model)
    return {"slm": slm.to_dict(), "embedder": embedder.to_dict()}


def build_snapshot(args: argparse.Namespace) -> dict[str, Any]:
    """Assemble the full manifest."""
    datasets = dataset_inventory()
    models = model_inventory(args.dtype, args.quantization, args.revision)
    return {
        "generated_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "prompts": prompt_inventory(),
        "datasets": datasets,
        "models": models,
    }


def register_in_mlflow(snapshot: dict[str, Any], tracking_uri: str | None) -> dict[str, Any]:
    """Log the manifest as one MLflow run and return its identifiers."""
    import mlflow

    from cybersoc.config import get_settings
    from cybersoc.llmops.tracking import portable_tracking_uri

    uri = tracking_uri or get_settings().mlflow_tracking_uri
    if uri.startswith("sqlite:///"):
        Path(uri.removeprefix("sqlite:///")).parent.mkdir(parents=True, exist_ok=True)

    mlflow.set_tracking_uri(uri)
    mlflow.set_experiment(EXPERIMENT)
    experiment = mlflow.get_experiment_by_name(EXPERIMENT)

    params: dict[str, Any] = {
        "dataset_digest": snapshot["datasets"]["digest"],
        "model": snapshot["models"]["slm"]["label"],
        "embedder": snapshot["models"]["embedder"]["label"],
    }
    for prompt in snapshot["prompts"]:
        if "error" in prompt:
            continue
        params[f"prompt.{prompt['name']}"] = prompt["label"]
        params[f"prompt.{prompt['name']}.sha256"] = prompt["sha256"][:16]

    with mlflow.start_run(run_name="llmops-snapshot") as run:
        mlflow.set_tags({"week": "S7", "stage": "snapshot"})
        mlflow.log_params(params)
        mlflow.log_dict(snapshot, "manifest/llmops_manifest.json")
        run_id = run.info.run_id

    return {
        "tracking_uri": portable_tracking_uri(uri, PROJECT_ROOT),
        "experiment": EXPERIMENT,
        "experiment_id": experiment.experiment_id if experiment else None,
        "run_id": run_id,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Freeze prompts, datasets and models.")
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    parser.add_argument("--no-mlflow", action="store_true", help="write the manifest only")
    parser.add_argument("--tracking-uri", default=None)
    parser.add_argument("--dtype", default="float16", help="float16 | bfloat16 | nf4 ...")
    parser.add_argument("--quantization", default=None, help="4bit | 8bit ... if any")
    parser.add_argument("--revision", default="main", help="model revision / commit hash")
    args = parser.parse_args(argv)

    snapshot = build_snapshot(args)
    if not args.no_mlflow:
        snapshot["tracking"] = register_in_mlflow(snapshot, args.tracking_uri)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")

    print(f"prompts   : {len(snapshot['prompts'])}")
    for prompt in snapshot["prompts"]:
        label = prompt.get("label", prompt.get("name"))
        print(f"  {label:<28} {prompt.get('sha256', prompt.get('error', ''))[:16]}")
    digest = snapshot["datasets"]["digest"][:16]
    print(f"datasets  : {len(snapshot['datasets']['files'])} fichiers, digest {digest}")
    for item in snapshot["datasets"]["files"]:
        print(f"  {item['path']:<45} {item['sha256'][:12]} {item['bytes']:>8} o")
    if snapshot["datasets"]["missing"]:
        print(f"  absents  : {', '.join(snapshot['datasets']['missing'])}")
    print(f"modeles   : {snapshot['models']['slm']['label']}")
    print(f"            {snapshot['models']['embedder']['label']}")
    if "tracking" in snapshot:
        print(f"mlflow    : run {snapshot['tracking']['run_id']}")
    print(f"manifest  : {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
