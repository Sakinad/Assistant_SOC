"""Vector-RAG pipeline (week 4): retrieve -> prompt -> generate -> cited answer.

The pipeline is deliberately **model-agnostic**: any object implementing
:class:`LLM` can be plugged in. That way the retrieval side, the prompt and the
evaluation harness can be built and tested before the team freezes the SLM
choice (Qwen vs Phi), and swapping the model becomes a one-line change.

Design rules encoded here:

* answers must be **grounded**: the prompt forbids using anything but the
  retrieved context;
* answers must be **cited**: every claim carries ``[n]`` pointing to a source;
* an answer with no citation is treated as a refusal — that is the objective
  signal used by the evaluation harness (``RagAnswer.refused``);
* no answer is ever produced from an empty context.
"""

from __future__ import annotations

import re
import time
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from typing import Any, Protocol

import numpy as np

from cybersoc.llmops.prompts import Prompt, load_prompt
from cybersoc.llmops.tracing import Tracer
from cybersoc.rag.embeddings import Embedder
from cybersoc.rag.vectorstore import RetrievedChunk, VectorStore
from cybersoc.security.audit import AuditLog
from cybersoc.security.injection import InjectionGuard

#: Versioned system prompt (week 7). The text lives in ``prompts/rag_answer_v1.md``
#: so that a change is a reviewed diff; the version and its SHA-256 travel with
#: every answer (``RagAnswer.prompt_version``) and every tracked run.
DEFAULT_PROMPT = load_prompt("rag_answer")
SYSTEM_PROMPT = DEFAULT_PROMPT.text

REFUSAL_FR = "Je ne sais pas d'après la base de connaissances."

CITATION_RE = re.compile(r"\[(\d{1,2})\]")
SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+")

DEFAULT_MAX_TOKENS = 220


@dataclass(frozen=True)
class Source:
    """One retrieved passage, numbered as it appears in the prompt."""

    index: int
    chunk_id: str
    source_id: str
    title: str
    source_type: str
    score: float
    snippet: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RagAnswer:
    """Result of one question, with everything needed to audit it."""

    question: str
    answer: str
    status: str  # "answered" | "refused"
    sources: list[Source] = field(default_factory=list)
    cited: list[int] = field(default_factory=list)
    invalid_citations: list[int] = field(default_factory=list)
    retrieved: int = 0
    latency_ms: float = 0.0
    model: str = ""
    prompt_version: str = ""
    attributed: bool = False
    #: why the pipeline refused before generating ("" when it did not)
    blocked_by: str = ""

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["sources"] = [source.to_dict() for source in self.sources]
        return payload


class LLM(Protocol):
    """Minimal contract: chat messages in, text out."""

    name: str

    def generate(self, messages: Sequence[dict[str, str]], *, max_new_tokens: int) -> str:
        ...


class StubLLM:
    """Deterministic offline stand-in used by the unit tests.

    It does not pretend to answer: it cites the first passage when one exists and
    refuses otherwise, which is exactly the behaviour the harness must detect.
    """

    name = "stub"

    def generate(self, messages: Sequence[dict[str, str]], *, max_new_tokens: int) -> str:
        prompt = messages[-1]["content"]
        if "[1]" in prompt:
            return "Réponse de test fondée sur le premier passage [1]."
        return REFUSAL_FR


class TransformersLLM:
    """Local causal LM loaded with ``transformers`` (CPU by default).

    The model is loaded lazily: importing this module never downloads weights.
    Generation is greedy (``do_sample=False``) so that two runs on the same
    context produce the same answer — mandatory for a reproducible evaluation.
    """

    def __init__(
        self,
        model_id: str,
        *,
        device: str = "cpu",
        dtype: str = "float32",
        max_input_tokens: int = 4096,
    ) -> None:
        self.name = model_id
        self._model_id = model_id
        self._device = device
        self._dtype = dtype
        self._max_input_tokens = max_input_tokens
        self._model: Any = None
        self._tokenizer: Any = None

    def _load(self) -> tuple[Any, Any]:
        if self._model is None:
            import torch
            from transformers import AutoModelForCausalLM, AutoTokenizer

            dtypes = {
                "float32": torch.float32,
                "float16": torch.float16,
                "bfloat16": torch.bfloat16,
            }
            torch_dtype = dtypes.get(self._dtype, torch.float32)
            self._tokenizer = AutoTokenizer.from_pretrained(self._model_id)
            self._model = AutoModelForCausalLM.from_pretrained(
                self._model_id,
                dtype=torch_dtype,
            ).to(self._device)
            self._model.eval()
        return self._model, self._tokenizer

    def generate(self, messages: Sequence[dict[str, str]], *, max_new_tokens: int) -> str:
        model, tokenizer = self._load()
        import torch

        text = tokenizer.apply_chat_template(
            list(messages), tokenize=False, add_generation_prompt=True
        )
        inputs = tokenizer(
            text,
            return_tensors="pt",
            truncation=True,
            max_length=self._max_input_tokens,
        ).to(self._device)

        with torch.no_grad():
            output = model.generate(
                **inputs,
                max_new_tokens=max_new_tokens,
                do_sample=False,
                repetition_penalty=1.05,
                pad_token_id=tokenizer.pad_token_id or tokenizer.eos_token_id,
            )
        generated = output[0][inputs["input_ids"].shape[-1] :]
        return tokenizer.decode(generated, skip_special_tokens=True).strip()


def resolve_device(requested: str = "auto") -> str:
    """Return a usable torch device: ``cuda`` when available, else ``cpu``."""
    if requested != "auto":
        return requested
    try:
        import torch
    except ImportError:  # pragma: no cover - transformers always pulls torch
        return "cpu"
    return "cuda" if torch.cuda.is_available() else "cpu"


def parse_citations(text: str) -> list[int]:
    """Return the sorted, de-duplicated citation numbers found in ``text``."""
    return sorted({int(match) for match in CITATION_RE.findall(text)})


def _clean(text: str) -> str:
    return " ".join(text.split())


def _l2(matrix: np.ndarray) -> np.ndarray:
    """Row-normalise a vector matrix (no-op safe on an empty array)."""
    if matrix.size == 0:
        return matrix
    norms = np.linalg.norm(matrix, axis=1, keepdims=True)
    return matrix / np.maximum(norms, 1e-8)


class VectorRAG:
    """Retrieve, then generate a cited answer."""

    def __init__(
        self,
        store: VectorStore,
        llm: LLM,
        *,
        embedder: Embedder | None = None,
        attribute: bool = True,
        attribute_threshold: float = 0.55,
        top_k: int = 5,
        max_chars_per_source: int = 1200,
        max_context_chars: int = 6000,
        prompt: Prompt | None = None,
        tracer: Tracer | None = None,
        guard: InjectionGuard | None = None,
        audit: AuditLog | None = None,
    ) -> None:
        self._store = store
        self._llm = llm
        self._embedder = embedder
        self._prompt = prompt or DEFAULT_PROMPT
        self._tracer = tracer or Tracer(enabled=False)
        self._guard = guard
        self._audit = audit
        self.attribute = attribute
        self.attribute_threshold = attribute_threshold
        self.top_k = top_k
        self.max_chars_per_source = max_chars_per_source
        self.max_context_chars = max_context_chars

    # -- retrieval ---------------------------------------------------------
    def retrieve(self, question: str, top_k: int | None = None) -> list[Source]:
        hits: list[RetrievedChunk] = self._store.query(question, top_k=top_k or self.top_k)
        sources: list[Source] = []
        budget = self.max_context_chars
        for position, hit in enumerate(hits, start=1):
            if budget <= 0:
                break
            snippet = _clean(hit.text)[: self.max_chars_per_source]
            snippet = snippet[:budget]
            budget -= len(snippet)
            sources.append(
                Source(
                    index=position,
                    chunk_id=hit.chunk_id,
                    source_id=str(hit.metadata.get("source_id", "")),
                    title=str(hit.metadata.get("name", "")),
                    source_type=str(hit.metadata.get("source_type", "")),
                    score=round(hit.score, 4),
                    snippet=snippet,
                )
            )
        return sources

    # -- prompt ------------------------------------------------------------
    def build_prompt(self, question: str, sources: Sequence[Source]) -> list[dict[str, str]]:
        blocks = [
            f"[{source.index}] {source.source_id} — {source.title} "
            f"({source.source_type})\n{source.snippet}"
            for source in sources
        ]
        context = "\n\n".join(blocks) if blocks else "(contexte vide)"
        user = f"<CONTEXTE>\n{context}\n</CONTEXTE>\n\n<QUESTION>\n{question}\n</QUESTION>"
        return [
            {"role": "system", "content": self._prompt.text},
            {"role": "user", "content": user},
        ]

    # -- post-hoc attribution ----------------------------------------------
    def _attribute_sentences(
        self, text: str, sources: Sequence[Source]
    ) -> tuple[str, list[int]]:
        """Attach every sentence to its closest passage, then cite it.

        Small SLMs rarely follow a citation-format instruction, so the reference
        is not asked from the model but computed: each sentence is embedded and
        matched against the retrieved passages. A sentence whose best match falls
        below ``attribute_threshold`` is left without a reference, which keeps
        the answer in the "refused" state rather than fabricating support.
        """
        if self._embedder is None:
            return text, []

        sentences = [
            sentence.strip()
            for sentence in SENTENCE_SPLIT.split(text)
            if len(sentence.strip()) > 15
        ]
        if not sentences:
            return text, []

        sentence_vectors = _l2(np.asarray(self._embedder.embed_documents(sentences)))
        source_vectors = _l2(
            np.asarray(self._embedder.embed_documents([source.snippet for source in sources]))
        )
        similarity = sentence_vectors @ source_vectors.T
        best = similarity.argmax(axis=1)
        best_scores = similarity[np.arange(len(sentences)), best]

        cited: list[int] = []
        rebuilt: list[str] = []
        for position, sentence in enumerate(sentences):
            if best_scores[position] < self.attribute_threshold:
                rebuilt.append(sentence)
                continue
            number = int(best[position]) + 1
            cited.append(number)
            core = re.sub(r"[.!?]+$", "", sentence)
            rebuilt.append(f"{core} [{number}].")
        return " ".join(rebuilt), sorted(set(cited))

    # -- generation --------------------------------------------------------
    def answer(
        self,
        question: str,
        *,
        top_k: int | None = None,
        max_new_tokens: int = DEFAULT_MAX_TOKENS,
    ) -> RagAnswer:
        started = time.perf_counter()

        if self._guard is not None:
            verdict = self._guard.scan(question)
            if verdict.blocked:
                return self._refuse(question, started, "prompt_injection", verdict.rules)

        with self._tracer.span(
            "rag.retrieve", question=question, top_k=top_k or self.top_k
        ) as span:
            sources = self.retrieve(question, top_k=top_k)
            span["sources"] = len(sources)
        return self.answer_from_sources(
            question, sources, max_new_tokens=max_new_tokens, started=started
        )

    def _refuse(
        self,
        question: str,
        started: float,
        reason: str,
        rules: tuple[str, ...] = (),
    ) -> RagAnswer:
        """Refuse before generation, and keep the reason in the audit trail."""
        answer = RagAnswer(
            question=question,
            answer=REFUSAL_FR,
            status="refused",
            retrieved=0,
            latency_ms=round((time.perf_counter() - started) * 1000, 1),
            model=self._llm.name,
            prompt_version=self._prompt.label,
            blocked_by=reason,
        )
        self._audit_answer(answer, rules)
        return answer

    def _audit_answer(self, answer: RagAnswer, rules: tuple[str, ...] = ()) -> None:
        if self._audit is not None:
            self._audit.log_answer(answer, guard_rules=rules)

    def answer_from_sources(
        self,
        question: str,
        sources: Sequence[Source],
        *,
        max_new_tokens: int = DEFAULT_MAX_TOKENS,
        started: float | None = None,
    ) -> RagAnswer:
        """Generate a cited answer from sources retrieved elsewhere.

        Used by the graph and hybrid retrievers (week 5): they produce the same
        :class:`Source` objects, so the prompt, the citation validation and the
        refusal guard are shared instead of duplicated.
        """
        started = time.perf_counter() if started is None else started

        # Direct injection, then indirect injection carried by the passages.
        guard_rules: tuple[str, ...] = ()
        if self._guard is not None:
            verdict = self._guard.scan(question)
            if verdict.blocked:
                return self._refuse(question, started, "prompt_injection", verdict.rules)
            sources, rejected = self._guard.scan_sources(sources)
            if rejected:
                guard_rules = tuple(sorted({rule for _, v in rejected for rule in v.rules}))

        if not sources:
            reason = "poisoned_context" if guard_rules else ""
            return self._refuse(question, started, reason, guard_rules)

        with self._tracer.span(
            "rag.prompt", prompt=self._prompt.label, sources=len(sources)
        ) as span:
            messages = self.build_prompt(question, sources)
            span["prompt_chars"] = len(messages[-1]["content"])

        with self._tracer.span(
            "rag.generate", model=self._llm.name, max_new_tokens=max_new_tokens
        ) as span:
            text = self._llm.generate(messages, max_new_tokens=max_new_tokens).strip()
            span["answer_chars"] = len(text)

        cited = parse_citations(text)
        attributed = False
        if not cited and self.attribute:
            with self._tracer.span("rag.attribute", threshold=self.attribute_threshold) as span:
                text, cited = self._attribute_sentences(text, sources)
                attributed = bool(cited)
                span["attributed"] = attributed

        valid_range = range(1, len(sources) + 1)
        invalid = [number for number in cited if number not in valid_range]
        answered = bool(cited) and not invalid
        with self._tracer.span("rag.validate", citations=len(cited), invalid=len(invalid)) as span:
            span["status"] = "answered" if answered else "refused"

        answer = RagAnswer(
            question=question,
            answer=text,
            status="answered" if answered else "refused",
            sources=list(sources),
            cited=[number for number in cited if number in valid_range],
            invalid_citations=invalid,
            retrieved=len(sources),
            latency_ms=round((time.perf_counter() - started) * 1000, 1),
            model=self._llm.name,
            prompt_version=self._prompt.label,
            attributed=attributed,
        )
        self._audit_answer(answer, guard_rules)
        return answer
