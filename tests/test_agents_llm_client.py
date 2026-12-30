"""HttpLLM, FailSafeLLM and the factory (week 7). No network: the opener is injected."""
import io
import json
import urllib.error

import pytest

from cybersoc.agents.llm_client import FailSafeLLM, HttpLLM, LLMError, http_llm_from_env
from cybersoc.agents.mocks import classify_by_rules


class FakeResponse:
    def __init__(self, body: bytes):
        self._body = body

    def read(self, n=-1):
        return self._body if n < 0 else self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def chat_body(content, usage=(10, 5)):
    return json.dumps({"choices": [{"message": {"content": content}}],
                       "usage": {"prompt_tokens": usage[0], "completion_tokens": usage[1]}}).encode()


class Script:
    """Opener that plays a list of results (bytes -> response, Exception -> raised)."""

    def __init__(self, *steps):
        self.steps, self.requests = list(steps), []

    def __call__(self, request, timeout=None):
        self.requests.append((request, timeout))
        step = self.steps.pop(0) if len(self.steps) > 1 else self.steps[0]
        if isinstance(step, Exception):
            raise step
        return FakeResponse(step)


def http_error(code):
    return urllib.error.HTTPError("http://x/v1/chat/completions", code, "err", {}, io.BytesIO(b""))


MESSAGES = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]


def make(opener, **kw):
    sleeps = []
    llm = HttpLLM("http://localhost:8000/v1/", "cybersoc", opener=opener, sleep=sleeps.append, **kw)
    llm.sleeps = sleeps
    return llm


def test_generate_returns_text_and_records_stats():
    opener = Script(chat_body("hello", usage=(12, 7)))
    llm = make(opener)
    assert llm.generate(MESSAGES, max_new_tokens=50) == "hello"
    summary = llm.stats.summary()
    assert (summary["calls"], summary["failures"], summary["retries"]) == (1, 0, 0)
    assert (summary["prompt_tokens"], summary["completion_tokens"]) == (12, 7)
    assert llm.name == "http:cybersoc"


def test_request_is_greedy_bounded_and_authenticated():
    opener = Script(chat_body("x"))
    llm = make(opener, api_key="s3cret-key", timeout_s=7)
    llm.generate(MESSAGES, max_new_tokens=99999)
    request, timeout = opener.requests[0]
    sent = json.loads(request.data)
    assert request.full_url == "http://localhost:8000/v1/chat/completions"
    assert sent["temperature"] == 0.0 and sent["stream"] is False
    assert sent["max_tokens"] == 2048                      # capped
    assert request.get_header("Authorization") == "Bearer s3cret-key"
    assert timeout == 7


def test_api_key_never_appears_in_repr_or_errors():
    llm = make(Script(http_error(401)), api_key="s3cret-key")
    assert "s3cret-key" not in repr(llm)
    with pytest.raises(LLMError) as err:
        llm.generate(MESSAGES, max_new_tokens=10)
    assert "s3cret-key" not in str(err.value)


def test_retries_transient_errors_with_backoff():
    opener = Script(http_error(503), urllib.error.URLError("down"), chat_body("ok"))
    llm = make(opener, max_retries=2, backoff_s=0.5)
    assert llm.generate(MESSAGES, max_new_tokens=10) == "ok"
    assert llm.stats.retries == 2 and llm.sleeps == [0.5, 1.0]


def test_client_errors_are_not_retried():
    opener = Script(http_error(400))
    llm = make(opener, max_retries=3)
    with pytest.raises(LLMError, match="HTTP 400"):
        llm.generate(MESSAGES, max_new_tokens=10)
    assert len(opener.requests) == 1 and llm.stats.failures == 1


def test_gives_up_after_the_retry_budget():
    opener = Script(TimeoutError("slow"))
    llm = make(opener, max_retries=2)
    with pytest.raises(LLMError, match="unreachable after 3"):
        llm.generate(MESSAGES, max_new_tokens=10)
    assert len(opener.requests) == 3


@pytest.mark.parametrize("body", [b"not json", b"[]", json.dumps({"choices": []}).encode(),
                                  json.dumps({"choices": [{"message": {"content": 5}}]}).encode(),
                                  b"x" * 1_000_001])
def test_malformed_or_oversized_answers_are_refused(body):
    with pytest.raises(LLMError):
        make(Script(body)).generate(MESSAGES, max_new_tokens=10)


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://host/v1", "localhost:8000", ""])
def test_only_http_urls_are_accepted(url):
    with pytest.raises(ValueError):
        HttpLLM(url, "m")


def test_bad_messages_are_refused_before_any_request():
    opener = Script(chat_body("x"))
    llm = make(opener)
    for bad in ([], [{"role": "tool", "content": "x"}], [{"role": "user", "content": 3}]):
        with pytest.raises(LLMError):
            llm.generate(bad, max_new_tokens=10)
    assert opener.requests == []


def test_failsafe_turns_errors_into_empty_answers():
    safe = FailSafeLLM(make(Script(TimeoutError()), max_retries=0))
    assert safe.generate(MESSAGES, max_new_tokens=10) == ""
    assert safe.errors == 1 and "unreachable" in safe.last_error
    assert safe.name == "http:cybersoc"


def test_from_env():
    assert http_llm_from_env({}) is None
    llm = http_llm_from_env({"CYBERSOC_LLM_URL": "http://h:1/v1", "CYBERSOC_LLM_MODEL": "m",
                             "CYBERSOC_LLM_TIMEOUT": "oops"})
    assert llm.name == "http:m" and llm.timeout_s == 30.0


# -- end to end through the real workflow -------------------------------------------------
ALERT = {"alert_id": "lab-5760", "hostname": "victime-ubuntu", "severity": 10, "rule_id": "5760",
         "rule_desc": "sshd: authentication failed.", "src_ip": "192.168.56.20", "user": "root"}


def test_workflow_uses_the_served_model_answer():
    from cybersoc.agents.factory import build_soc_workflow
    from cybersoc.agents.mocks import MockRetriever

    answer = json.dumps(classify_by_rules("failed password for root"))
    env = {"CYBERSOC_LLM_URL": "http://h:1/v1", "CYBERSOC_LLM_MODEL": "m"}
    assembly = build_soc_workflow(env, retriever=MockRetriever())
    assembly.llm.inner._opener = Script(chat_body(answer))
    run = assembly.workflow.start(ALERT)
    assert assembly.info["mode"] == "model" and assembly.info["model"] == "http:m"
    assert run.state["triage"]["category"] == "brute_force"
    assert run.status == "awaiting_approval"


def test_unreachable_model_sends_the_alert_to_a_human_instead_of_crashing():
    from cybersoc.agents.factory import build_soc_workflow
    from cybersoc.agents.mocks import MockRetriever

    env = {"CYBERSOC_LLM_URL": "http://h:1/v1"}
    assembly = build_soc_workflow(env, retriever=MockRetriever())
    assembly.llm.inner._opener = Script(urllib.error.URLError("refused"))
    assembly.llm.inner.max_retries = 0
    run = assembly.workflow.start(ALERT)
    assert run.state["triage"] is None                      # unusable triage...
    assert run.status == "awaiting_approval"                # ...is investigated, never closed
    assert assembly.llm.errors >= 1
