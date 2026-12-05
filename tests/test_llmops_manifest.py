"""Tests for dataset fingerprinting and model records (week 7)."""

from __future__ import annotations

import json

import pytest

from cybersoc.llmops.datasets import (
    build_manifest,
    fingerprint_file,
    manifest_digest,
)
from cybersoc.llmops.models import describe_embedder, describe_model


def test_fingerprint_is_stable_and_counts_lines(tmp_path) -> None:
    path = tmp_path / "eval.jsonl"
    path.write_text('{"a": 1}\n{"a": 2}\n', encoding="utf-8")

    first = fingerprint_file(path, root=tmp_path)
    second = fingerprint_file(path, root=tmp_path)

    assert first == second
    assert first.path == "eval.jsonl"
    assert first.lines == 2
    assert first.bytes == path.stat().st_size
    assert len(first.sha256) == 64


def test_fingerprint_changes_when_one_byte_changes(tmp_path) -> None:
    path = tmp_path / "eval.jsonl"
    path.write_text('{"a": 1}\n', encoding="utf-8")
    before = fingerprint_file(path, root=tmp_path).sha256

    path.write_text('{"a": 2}\n', encoding="utf-8")
    assert fingerprint_file(path, root=tmp_path).sha256 != before


def test_missing_file_raises(tmp_path) -> None:
    with pytest.raises(FileNotFoundError, match="dataset not found"):
        fingerprint_file(tmp_path / "absent.jsonl", root=tmp_path)


def test_manifest_totals_and_order(tmp_path) -> None:
    (tmp_path / "a.jsonl").write_text("{}\n", encoding="utf-8")
    (tmp_path / "b.jsonl").write_text("{}\n{}\n", encoding="utf-8")

    manifest = build_manifest(
        [tmp_path / "a.jsonl", tmp_path / "b.jsonl"],
        root=tmp_path,
        generated_at="2026-12-05T00:00:00+00:00",
    )

    assert manifest["generated_at"] == "2026-12-05T00:00:00+00:00"
    assert [item["path"] for item in manifest["files"]] == ["a.jsonl", "b.jsonl"]
    assert manifest["total_lines"] == 3


def test_manifest_digest_is_order_sensitive(tmp_path) -> None:
    (tmp_path / "a.jsonl").write_text("{}\n", encoding="utf-8")
    (tmp_path / "b.jsonl").write_text("[]\n", encoding="utf-8")

    forward = build_manifest([tmp_path / "a.jsonl", tmp_path / "b.jsonl"], root=tmp_path)
    backward = build_manifest([tmp_path / "b.jsonl", tmp_path / "a.jsonl"], root=tmp_path)

    assert manifest_digest(forward) != manifest_digest(backward)


def test_model_record_label_contains_format_and_adapter() -> None:
    record = describe_model(
        "Qwen/Qwen2.5-3B-Instruct",
        revision="abc123",
        dtype="nf4",
        quantization="4bit",
        adapter="maroua-week6-lora",
    )
    assert record.label.startswith("Qwen/Qwen2.5-3B-Instruct@abc123")
    assert "[nf4]" in record.label
    assert "[4bit]" in record.label
    assert record.label.endswith("+maroua-week6-lora")


def test_model_record_defaults_to_main_revision() -> None:
    record = describe_model("model-x")
    assert record.revision == "main"
    assert json.loads(json.dumps(record.to_dict()))["revision"] == "main"


def test_empty_model_id_is_rejected() -> None:
    with pytest.raises(ValueError, match="must not be empty"):
        describe_model("   ")


def test_embedder_is_described_like_any_versioned_asset() -> None:
    record = describe_embedder("BAAI/bge-small-en-v1.5")
    assert record.model_id == "BAAI/bge-small-en-v1.5"
    assert record.label == "BAAI/bge-small-en-v1.5@main"
