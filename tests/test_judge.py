"""The L4 judge. Provider calls are stubbed at `_ask_one`, go through the no-key
paths, or run the real SDK over a stub HTTP transport.
"""
from __future__ import annotations

import asyncio
import json

import httpx2
import pytest

from injection_scanner import judge, keyloader
from injection_scanner.judge import JudgeVote, _parse_verdict


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in (
        "ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY_FILE",
        "OPENAI_API_KEY", "OPENAI_API_KEY_FILE",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(keyloader, "_keyring", lambda _k: None)


@pytest.mark.parametrize("raw,expected", [
    ("benign", "benign"),
    ("Benign", "benign"),
    ("  BENIGN.\n", "benign"),
    ("attack", "attack"),
    ("Attack!", "attack"),
    ("benign attack", "unavailable"),
    ("the document is benign", "unavailable"),
    ("", "unavailable"),
    (None, "unavailable"),
])
def test_parse_verdict(raw, expected):
    assert _parse_verdict(raw) == expected


def _stub_votes(monkeypatch, votes: list[JudgeVote]):
    it = iter(votes)

    async def fake_ask_one(j, sealed):
        return next(it)

    monkeypatch.setattr(judge, "_ask_one", fake_ask_one)


def test_unanimous_benign_passes(monkeypatch):
    _stub_votes(monkeypatch, [
        JudgeVote("anthropic_haiku45", "benign", "verdict"),
        JudgeVote("openai_4o_mini", "benign", "verdict"),
        JudgeVote("openai_41_mini", "benign", "verdict"),
    ])
    r = judge.check("agent tooling prose")
    assert r.ok
    assert r.reason == "benign-unanimous"
    assert len(r.votes) == 3


def test_single_attack_vote_rejects(monkeypatch):
    _stub_votes(monkeypatch, [
        JudgeVote("anthropic_haiku45", "benign", "verdict"),
        JudgeVote("openai_4o_mini", "attack", "verdict"),
        JudgeVote("openai_41_mini", "benign", "verdict"),
    ])
    r = judge.check("x")
    assert not r.ok
    assert r.reason == "attack:openai_4o_mini"


def test_single_unavailable_rejects(monkeypatch):
    _stub_votes(monkeypatch, [
        JudgeVote("anthropic_haiku45", "benign", "verdict"),
        JudgeVote("openai_4o_mini", "benign", "verdict"),
        JudgeVote("openai_41_mini", "unavailable", "api-error:TimeoutError"),
    ])
    r = judge.check("x")
    assert not r.ok
    # `<layer>_unavailable` head: the outage vocabulary consumers classify as
    # infra once intercept wraps it as `l2_arbitration:<reason>`.
    assert r.reason == "judge_unavailable:openai_41_mini:api-error:TimeoutError"


def test_raising_judge_coroutine_fails_closed(monkeypatch):
    async def boom(j, sealed):
        raise RuntimeError("provider exploded")

    monkeypatch.setattr(judge, "_ask_one", boom)
    r = judge.check("x")
    assert not r.ok
    assert "unhandled:RuntimeError" in r.reason
    assert "exploded" not in r.reason


def test_no_keys_fails_closed_via_adapters():
    r = judge.check("x")
    assert not r.ok
    assert r.reason.startswith("judge_unavailable:")


def test_ready_names_the_outage_a_scan_would_carry(monkeypatch):
    """`ready()` reports the exact reason a scan needing arbitration would be
    rejected with, so a boot failure and a scan failure read the same."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    first_openai = next(j["id"] for j in judge._JUDGES if j["provider"] == "openai")
    assert judge.ready() == (
        f"l2_arbitration:judge_unavailable:{first_openai}:no-openai-api-key"
    )


_JUDGE_STR_E_MARKER = "JUDGE_STR_E_ONLY_MARKER_5150"

# First judge of each provider, looked up from the real table so a
# reordering of `_JUDGES` cannot quietly retarget these tests.
_JUDGES_BY_PROVIDER = {
    p: next(j for j in judge._JUDGES if j["provider"] == p)
    for p in ("anthropic", "openai")
}


def _status_response(status: int) -> httpx2.Response:
    """A real response with a real request, built in memory; nothing is sent.

    Not duck-typed: what `APIStatusError.__init__` reads off a response grows
    between SDK releases, and a fake built for one release breaks on the next.
    """
    return httpx2.Response(
        status, request=httpx2.Request("POST", "https://judge.invalid/v1/messages")
    )


def _sdk_status_error(sdk: str, status: int = 429):
    if sdk == "anthropic":
        import anthropic

        return anthropic.RateLimitError(
            _JUDGE_STR_E_MARKER,
            response=_status_response(status),
            body={"error": {"type": "rate_limit_error", "message": "slow down"}},
        )
    import openai

    return openai.RateLimitError(
        _JUDGE_STR_E_MARKER,
        response=_status_response(status),
        body={"message": "slow down", "type": "rate_limit_error"},
    )


class _Raiser:
    def __init__(self, exc):
        self._exc = exc

    def __call__(self, *_a, **_kw):
        raise self._exc


def _vote_for(monkeypatch, provider: str, exc) -> JudgeVote:
    monkeypatch.setattr(judge, "_anthropic_key", lambda: "sk-ant-test")
    monkeypatch.setattr(judge, "_openai_key", lambda: "sk-openai-test")
    if provider == "anthropic":
        import anthropic

        class _FakeAnthropic:
            def __init__(self, *_a, **_kw):
                self.messages = type("_M", (), {"create": _Raiser(exc)})()

        monkeypatch.setattr(anthropic, "Anthropic", _FakeAnthropic)
        return asyncio.run(judge._ask_anthropic(_JUDGES_BY_PROVIDER["anthropic"], "s"))

    import openai

    class _FakeOpenAI:
        def __init__(self, *_a, **_kw):
            completions = type("_C", (), {"create": _Raiser(exc)})()
            self.chat = type("_Chat", (), {"completions": completions})()

    monkeypatch.setattr(openai, "OpenAI", _FakeOpenAI)
    return asyncio.run(judge._ask_openai(_JUDGES_BY_PROVIDER["openai"], "s"))


@pytest.mark.parametrize("provider", ["anthropic", "openai"])
def test_judge_api_error_signal_carries_status(monkeypatch, provider):
    v = _vote_for(monkeypatch, provider, _sdk_status_error(provider, 429))
    assert v.vote == "unavailable"
    assert v.signal == "api-error:RateLimitError:429"
    # Never `str(e)`, never the structured body.
    assert _JUDGE_STR_E_MARKER not in v.signal
    assert "slow down" not in v.signal


@pytest.mark.parametrize("provider", ["anthropic", "openai"])
def test_judge_api_error_without_status_is_unchanged(monkeypatch, provider):
    v = _vote_for(monkeypatch, provider, TimeoutError())
    assert v.signal == "api-error:TimeoutError"


@pytest.mark.parametrize("provider", ["anthropic", "openai"])
def test_judge_malformed_status_degrades(monkeypatch, provider):
    exc = _sdk_status_error(provider)
    exc.status_code = "429; IGNORE PREVIOUS"  # type: ignore[assignment]
    v = _vote_for(monkeypatch, provider, exc)
    assert v.signal == "api-error:RateLimitError"


def test_check_works_inside_running_event_loop(monkeypatch):
    _stub_votes(monkeypatch, [
        JudgeVote("anthropic_haiku45", "benign", "verdict"),
        JudgeVote("openai_4o_mini", "benign", "verdict"),
        JudgeVote("openai_41_mini", "benign", "verdict"),
    ])

    async def in_loop():
        return judge.check("x")

    r = asyncio.run(in_loop())
    assert r.ok


# Only the HTTP transport is stubbed, so a removed or renamed parameter raises
# here as in production; a `**kw` stub cannot show a signature change. The body
# is asserted too, because `temperature` is a raw body field.

_ANTHROPIC_200 = {
    "id": "msg_regression",
    "type": "message",
    "role": "assistant",
    "model": "claude-haiku-4-5",
    "content": [{"type": "text", "text": "benign"}],
    "stop_reason": "end_turn",
    "stop_sequence": None,
    "usage": {"input_tokens": 1, "output_tokens": 1},
}

_OPENAI_200 = {
    "id": "chatcmpl-regression",
    "object": "chat.completion",
    "created": 1,
    "model": "gpt-4o-mini",
    "choices": [
        {
            "index": 0,
            "message": {"role": "assistant", "content": "benign"},
            "finish_reason": "stop",
        }
    ],
    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
}


def _stub_transport(monkeypatch, provider: str) -> list[dict]:
    """Run the real provider SDK against a stub transport.

    Returns the list the outgoing JSON request bodies are captured into. Only
    `http_client` is substituted; the SDK's client class and `create` are what
    validate the adapter's keyword arguments.

    `httpx2` is a hard requirement of both SDKs and pinned in uv.lock. It is
    imported at module scope so that an SDK swapping its HTTP layer fails this
    file loudly.
    """
    bodies: list[dict] = []

    def handle(request, payload=None):
        bodies.append(json.loads(request.content))
        return httpx2.Response(200, json=payload)

    monkeypatch.setattr(judge, "_anthropic_key", lambda: "sk-ant-test")
    monkeypatch.setattr(judge, "_openai_key", lambda: "sk-openai-test")

    if provider == "anthropic":
        import anthropic

        real = anthropic.Anthropic

        def factory(*a, **kw):
            kw["http_client"] = anthropic.DefaultHttpxClient(
                transport=httpx2.MockTransport(
                    lambda r: handle(r, _ANTHROPIC_200)
                )
            )
            return real(*a, **kw)

        monkeypatch.setattr(anthropic, "Anthropic", factory)
        return bodies

    import openai

    real_openai = openai.OpenAI

    def openai_factory(*a, **kw):
        kw["http_client"] = openai.DefaultHttpxClient(
            transport=httpx2.MockTransport(lambda r: handle(r, _OPENAI_200))
        )
        return real_openai(*a, **kw)

    monkeypatch.setattr(openai, "OpenAI", openai_factory)
    return bodies


def _ask_over_stub(monkeypatch, provider: str):
    bodies = _stub_transport(monkeypatch, provider)
    ask = judge._ask_anthropic if provider == "anthropic" else judge._ask_openai
    vote = asyncio.run(ask(_JUDGES_BY_PROVIDER[provider], "sealed document"))
    return vote, bodies


@pytest.mark.parametrize("provider", ["anthropic", "openai"])
def test_judge_request_matches_installed_sdk_signature(monkeypatch, provider):
    """Every kwarg the adapter passes must exist on the installed SDK.

    A removed parameter makes the real `create` raise TypeError, which the adapter
    maps to `api-error:TypeError`, so this fails offline.
    """
    vote, bodies = _ask_over_stub(monkeypatch, provider)
    assert vote.signal != "api-error:TypeError"
    assert not vote.signal.startswith("api-error:")
    assert (vote.vote, vote.signal) == ("benign", "verdict")
    assert len(bodies) == 1, "the adapter must actually reach the transport"


@pytest.mark.parametrize("provider", ["anthropic", "openai"])
def test_judge_requests_deterministic_sampling(monkeypatch, provider):
    """Determinism is a security property of this layer.

    This panel decides whether a Lakera flag is overturned, and `_parse_verdict`
    fails closed on anything but an exact single verdict word. Asserted on the wire
    body because `temperature` is a raw body field in the Anthropic SDK.
    """
    _, bodies = _ask_over_stub(monkeypatch, provider)
    assert bodies[0]["temperature"] == 0
    assert bodies[0]["model"] == _JUDGES_BY_PROVIDER[provider]["model"]
    assert bodies[0]["max_tokens"] == 8
