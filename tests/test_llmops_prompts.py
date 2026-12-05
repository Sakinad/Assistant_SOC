"""Tests for the versioned prompt registry (week 7)."""

from __future__ import annotations

import pytest

from cybersoc.llmops.prompts import (
    PROMPTS_DIR,
    available_versions,
    fingerprint,
    list_prompts,
    load_prompt,
)


def _write(directory, name: str, version: int, body: str, meta_name: str | None = None):
    text = (
        "---\n"
        f"name: {meta_name or name}\n"
        f"version: {version}\n"
        "description: test prompt\n"
        "---\n"
        f"{body}\n"
    )
    path = directory / f"{name}_v{version}.md"
    path.write_text(text, encoding="utf-8")
    return path


def test_repository_prompt_is_loadable_and_labelled() -> None:
    prompt = load_prompt("rag_answer")
    assert prompt.label == "rag_answer@v1"
    assert "Je ne sais pas d'après la base de connaissances" in prompt.text
    assert len(prompt.sha256) == 64


def test_hash_is_stable_and_body_is_stripped() -> None:
    prompt = load_prompt("rag_answer")
    assert prompt.sha256 == fingerprint(prompt.text)
    assert prompt.text == prompt.text.strip()


def test_latest_version_is_selected_by_default(tmp_path) -> None:
    _write(tmp_path, "demo", 1, "version un")
    _write(tmp_path, "demo", 2, "version deux")
    assert load_prompt("demo", directory=tmp_path).version == 2
    assert available_versions("demo", tmp_path) == [1, 2]


def test_explicit_version_is_honoured(tmp_path) -> None:
    _write(tmp_path, "demo", 1, "version un")
    _write(tmp_path, "demo", 2, "version deux")
    assert load_prompt("demo", version=1, directory=tmp_path).text == "version un"


def test_unknown_version_raises(tmp_path) -> None:
    _write(tmp_path, "demo", 1, "version un")
    with pytest.raises(ValueError, match="no version 9"):
        load_prompt("demo", version=9, directory=tmp_path)


def test_unknown_name_raises(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        load_prompt("absent", directory=tmp_path)


def test_front_matter_must_match_the_file_name(tmp_path) -> None:
    _write(tmp_path, "demo", 1, "corps", meta_name="autre")
    with pytest.raises(ValueError, match="does not match the file name"):
        load_prompt("demo", directory=tmp_path)


def test_missing_front_matter_is_rejected(tmp_path) -> None:
    (tmp_path / "demo_v1.md").write_text("juste du texte", encoding="utf-8")
    with pytest.raises(ValueError, match="front matter"):
        load_prompt("demo", directory=tmp_path)


def test_empty_body_is_rejected(tmp_path) -> None:
    _write(tmp_path, "demo", 1, "   ")
    with pytest.raises(ValueError, match="empty prompt body"):
        load_prompt("demo", directory=tmp_path)


def test_editing_the_body_changes_the_hash(tmp_path) -> None:
    path = _write(tmp_path, "demo", 1, "corps initial")
    before = load_prompt("demo", directory=tmp_path).sha256
    path.write_text(
        path.read_text(encoding="utf-8").replace("initial", "modifie"), encoding="utf-8"
    )
    assert load_prompt("demo", directory=tmp_path).sha256 != before


def test_list_prompts_returns_the_latest_of_each_name() -> None:
    prompts = list_prompts()
    names = {prompt.name for prompt in prompts}
    assert "rag_answer" in names
    assert all(prompt.version >= 1 for prompt in prompts)
    assert PROMPTS_DIR.is_dir()
