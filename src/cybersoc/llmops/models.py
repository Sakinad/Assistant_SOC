"""Model versioning (week 7).

A model name is not a version. ``Qwen/Qwen2.5-1.5B-Instruct`` designates a
mutable Hub repository: the weights behind it can change, and a LoRA adapter on
top of it adds a second moving part. Every evaluation run therefore records:

* the model id **and** the revision (commit hash when known, ``main`` otherwise);
* the numeric format actually used (``float16``, ``nf4``...), because it changes
  both quality and speed;
* the adapter, when the run uses a fine-tuned checkpoint.

Nothing here downloads weights: the record describes what the caller used.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ModelRecord:
    """Everything needed to reload the exact model behind a run."""

    model_id: str
    revision: str = "main"
    dtype: str | None = None
    quantization: str | None = None
    adapter: str | None = None

    @property
    def label(self) -> str:
        """Compact identifier for reports, e.g. ``Qwen/...@main[nf4]``."""
        parts = [f"{self.model_id}@{self.revision}"]
        if self.dtype:
            parts.append(f"[{self.dtype}]")
        if self.quantization:
            parts.append(f"[{self.quantization}]")
        if self.adapter:
            parts.append(f"+{self.adapter}")
        return "".join(parts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "revision": self.revision,
            "dtype": self.dtype,
            "quantization": self.quantization,
            "adapter": self.adapter,
            "label": self.label,
        }


def describe_model(
    model_id: str,
    *,
    revision: str = "main",
    dtype: str | None = None,
    quantization: str | None = None,
    adapter: str | None = None,
) -> ModelRecord:
    """Build a record, rejecting an empty model id."""
    if not model_id or not model_id.strip():
        raise ValueError("model_id must not be empty")
    return ModelRecord(
        model_id=model_id.strip(),
        revision=revision or "main",
        dtype=dtype,
        quantization=quantization,
        adapter=adapter,
    )


def describe_embedder(model_id: str, *, revision: str = "main") -> ModelRecord:
    """Record the embedding model, which is a versioned asset too."""
    return describe_model(model_id, revision=revision)
