"""HTTP client for the served triage model (week 7).

Fati serves the fine-tuned model with vLLM (or Ollama), which exposes an OpenAI-style
``POST {base}/chat/completions``. This client implements the ``LLM`` protocol the agents already
use (``name`` and ``generate(messages, *, max_new_tokens) -> str``), so switching from the stub to
the real model is a configuration change, not a code change.

Design choices:

* **Standard library only** (``urllib``): no new dependency, easy to mock in tests.
* **Greedy decoding** (``temperature=0``), like ``evaluation/evaluate.py``, so the same alert gives
  the same answer.
* **Bounded**: request timeout, bounded retries with exponential back-off (network errors, 429 and
  5xx only: a 4xx is our bug and is never retried), response size cap.
* **Measured**: every call records latency and token usage (``stats``), which the experiment and
  the monitoring read.
* **Safe by default**: only ``http`` and ``https`` URLs; the API key never appears in ``repr`` or
  in an error message; the server's answer is never executed, only parsed as text.
* **Fail-safe** wrapper: :class:`FailSafeLLM` turns an unreachable model into an empty answer,
  which the triage agent already treats as "unusable" and sends to a human, instead of a crash.

Configuration (environment, never committed; see ``.env.example``)::

    CYBERSOC_LLM_URL      http://localhost:8000/v1      (empty -> stub model)
    CYBERSOC_LLM_MODEL    cybersoc-qwen2.5-3b-lora      (name given to vLLM --served-model-name)
    CYBERSOC_LLM_API_KEY  optional bearer key
    CYBERSOC_LLM_TIMEOUT  seconds, default 30
"""

from __future__ import annotations

import json
import math
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlparse

MAX_RESPONSE_BYTES = 1_000_000
MAX_TOKENS_CAP = 2048
RETRYABLE_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})


class LLMError(RuntimeError):
    """The model could not give a usable answer (message never contains the API key)."""


@dataclass
class LLMStats:
    """What the monitoring and the experiment need to know about the model calls."""

    calls: int = 0
    failures: int = 0
    retries: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latencies_ms: list[float] = field(default_factory=list)

    @staticmethod
    def _percentile(values: list[float], pct: float) -> float:
        if not values:
            return 0.0
        ordered = sorted(values)
        rank = max(0, min(len(ordered) - 1, math.ceil(pct / 100 * len(ordered)) - 1))
        return round(ordered[rank], 1)

    def summary(self) -> dict[str, Any]:
        total_s = sum(self.latencies_ms) / 1000
        return {
            "calls": self.calls,
            "failures": self.failures,
            "retries": self.retries,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "latency_ms_mean": round(sum(self.latencies_ms) / len(self.latencies_ms), 1)
            if self.latencies_ms else 0.0,
            "latency_ms_p50": self._percentile(self.latencies_ms, 50),
            "latency_ms_p95": self._percentile(self.latencies_ms, 95),
            "completion_tokens_per_s": round(self.completion_tokens / total_s, 1) if total_s else 0.0,
        }


def _validate_messages(messages: Sequence[Mapping[str, str]]) -> list[dict[str, str]]:
    clean: list[dict[str, str]] = []
    for message in messages:
        role, content = message.get("role"), message.get("content")
        if role not in {"system", "user", "assistant"} or not isinstance(content, str):
            raise LLMError("invalid chat message")
        clean.append({"role": role, "content": content})
    if not clean:
        raise LLMError("no messages to send")
    return clean


class HttpLLM:
    """OpenAI-compatible chat client (vLLM, Ollama, llama.cpp server...)."""

    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        api_key: Optional[str] = None,
        timeout_s: float = 30.0,
        max_retries: int = 2,
        backoff_s: float = 0.5,
        temperature: float = 0.0,
        opener: Optional[Callable[..., Any]] = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        parsed = urlparse(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("base_url must be an http(s) URL")
        if not model:
            raise ValueError("model name is required")
        self.endpoint = base_url.rstrip("/") + "/chat/completions"
        self.model = model
        self.name = f"http:{model}"
        self.timeout_s = float(timeout_s)
        self.max_retries = max(0, int(max_retries))
        self.backoff_s = float(backoff_s)
        self.temperature = float(temperature)
        self.stats = LLMStats()
        self._api_key = api_key or None
        self._opener = opener or urllib.request.urlopen
        self._sleep = sleep

    def __repr__(self) -> str:                         # never leak the key
        return f"HttpLLM(endpoint={self.endpoint!r}, model={self.model!r})"

    # ------------------------------------------------------------------ call
    def _request(self, payload: bytes) -> urllib.request.Request:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        return urllib.request.Request(self.endpoint, data=payload, headers=headers, method="POST")

    def _once(self, payload: bytes) -> dict[str, Any]:
        with self._opener(self._request(payload), timeout=self.timeout_s) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise LLMError("model response too large")
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise LLMError("model response is not JSON") from exc
        if not isinstance(data, dict):
            raise LLMError("unexpected model response shape")
        return data

    def generate(self, messages: Sequence[Mapping[str, str]], *, max_new_tokens: int) -> str:
        body = json.dumps({
            "model": self.model,
            "messages": _validate_messages(messages),
            "max_tokens": max(1, min(int(max_new_tokens), MAX_TOKENS_CAP)),
            "temperature": self.temperature,
            "stream": False,
        }).encode("utf-8")

        started = time.perf_counter()
        self.stats.calls += 1
        last_problem = "unknown error"
        for attempt in range(self.max_retries + 1):
            try:
                data = self._once(body)
                break
            except urllib.error.HTTPError as exc:
                last_problem = f"HTTP {exc.code}"
                if exc.code not in RETRYABLE_STATUS:
                    self.stats.failures += 1
                    raise LLMError(f"model server refused the request ({last_problem})") from None
            except LLMError:
                self.stats.failures += 1
                raise
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
                last_problem = type(exc).__name__
            if attempt < self.max_retries:
                self.stats.retries += 1
                self._sleep(self.backoff_s * (2 ** attempt))
        else:
            self.stats.failures += 1
            raise LLMError(f"model unreachable after {self.max_retries + 1} attempt(s) ({last_problem})")

        try:
            text = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            self.stats.failures += 1
            raise LLMError("model response has no message content") from None
        if not isinstance(text, str):
            self.stats.failures += 1
            raise LLMError("model content is not text")

        usage = data.get("usage") or {}
        self.stats.prompt_tokens += int(usage.get("prompt_tokens") or 0)
        self.stats.completion_tokens += int(usage.get("completion_tokens") or 0)
        self.stats.latencies_ms.append((time.perf_counter() - started) * 1000)
        return text


class FailSafeLLM:
    """Wraps a model: an error becomes an empty answer, which triage treats as 'unusable'.

    The workflow then investigates the alert and asks a human, instead of crashing or, worse,
    closing the alert. ``errors`` counts what happened so the API can show it in ``/health``.
    """

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.name = getattr(inner, "name", "llm")
        self.errors = 0
        self.last_error: Optional[str] = None

    def generate(self, messages: Sequence[Mapping[str, str]], *, max_new_tokens: int) -> str:
        try:
            return self.inner.generate(messages, max_new_tokens=max_new_tokens)
        except LLMError as exc:
            self.errors += 1
            self.last_error = str(exc)[:200]
            return ""

    @property
    def stats(self) -> Optional[LLMStats]:
        return getattr(self.inner, "stats", None)


def http_llm_from_env(env: Optional[Mapping[str, str]] = None) -> Optional[HttpLLM]:
    """Build the client from the environment, or ``None`` when no URL is configured."""
    import os

    env = os.environ if env is None else env
    url = (env.get("CYBERSOC_LLM_URL") or "").strip()
    if not url:
        return None
    try:
        timeout = float(env.get("CYBERSOC_LLM_TIMEOUT") or 30)
    except ValueError:
        timeout = 30.0
    return HttpLLM(
        url,
        (env.get("CYBERSOC_LLM_MODEL") or "").strip() or "cybersoc-triage",
        api_key=(env.get("CYBERSOC_LLM_API_KEY") or "").strip() or None,
        timeout_s=timeout,
    )
