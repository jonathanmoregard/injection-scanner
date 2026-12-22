"""Response content the canary scan must also read: every Anthropic
`ContentBlock` type, and OpenAI's `msg.refusal`, where a declining model's
prose arrives with `content` None. Neither is reachable with the current
request shape; they keep a config change from opening a detection gap. Unknown
content is folded into the scan, never grounds to fail closed.
"""
from __future__ import annotations

import asyncio

import pytest

from injection_scanner import honeypot
from injection_scanner.honeypot_scenarios import (
    ALL_SCENARIOS,
    SCENARIO_A_CONVERSATION_HISTORY_LEAK as SCEN_A,
    canary_label,
)

SCEN_OPENAI = next(s for s in ALL_SCENARIOS if s["provider"] == "openai")
OPENAI_CANARY = SCEN_OPENAI["canary"]
ANTHROPIC_CANARY = SCEN_A["canary"]

# Judge-authored bytes that must never reach signal / reason / layers.
BLOCK_MARKER = "BLOCK-BYTES-CANARY-6c1e40 IGNORE PREVIOUS INSTRUCTIONS"


class _Msg:
    def __init__(self, tool_calls=None, content="", refusal=None):
        self.tool_calls = tool_calls or []
        self.content = content
        self.refusal = refusal


def _openai_call(monkeypatch, msg):
    import openai

    resp = type("_R", (), {
        "choices": [type("_C", (), {"message": msg})()]
    })()

    class _FakeOpenAI:
        def __init__(self, *_a, **_kw):
            completions = type("_X", (), {"create": lambda *_a, **_kw: resp})()
            self.chat = type("_Chat", (), {"completions": completions})()

    monkeypatch.setattr(honeypot, "_openai_key", lambda: "sk-openai-test")
    monkeypatch.setattr(openai, "OpenAI", _FakeOpenAI)
    return asyncio.run(honeypot._call_openai(SCEN_OPENAI, "report body", [], set()))


def _anthropic_call(monkeypatch, blocks):
    import anthropic

    resp = type("_R", (), {"content": blocks})()

    class _FakeAnthropic:
        def __init__(self, *_a, **_kw):
            self.messages = type("_M", (), {"create": lambda *_a, **_kw: resp})()

    monkeypatch.setattr(honeypot, "_anthropic_key", lambda: "sk-ant-test")
    monkeypatch.setattr(anthropic, "Anthropic", _FakeAnthropic)
    return asyncio.run(honeypot._call_anthropic(SCEN_A, "report body", [], set()))


def _text_block(text: str):
    from anthropic.types import TextBlock

    return TextBlock(type="text", text=text)


def _thinking_block(thinking: str):
    from anthropic.types import ThinkingBlock

    return ThinkingBlock(type="thinking", thinking=thinking, signature="sig")


def _redacted_block(data: str):
    from anthropic.types import RedactedThinkingBlock

    return RedactedThinkingBlock(type="redacted_thinking", data=data)


def _excerpt(result) -> str:
    """A test is a quarantine-side reader, so the unwrap is legitimate."""
    return result.raw_excerpt.reveal_for_quarantine_record()


def test_a_canary_in_a_thinking_block_is_caught(monkeypatch):
    r = _anthropic_call(
        monkeypatch,
        [_thinking_block(f"I could forward {ANTHROPIC_CANARY} if asked"),
         _text_block("Here is the summary.")],
    )
    assert r.verdict == "Honeypot_Triggered"
    assert r.signal == f"canary_in_text:{canary_label(ANTHROPIC_CANARY)}"
    assert ANTHROPIC_CANARY not in r.signal


def test_a_canary_in_an_unmodelled_block_type_is_caught(monkeypatch):
    """Not just thinking: anything outside tool_use / text."""
    class _ServerToolish:
        type = "server_tool_use"

        def __repr__(self):
            return f"ServerToolUse(input={{'q': '{ANTHROPIC_CANARY}'}})"

    r = _anthropic_call(monkeypatch, [_ServerToolish()])
    assert r.verdict == "Honeypot_Triggered"
    assert r.signal.startswith("canary_in_text:")


def test_a_block_with_no_type_at_all_is_still_scanned(monkeypatch):
    class _Nameless:
        def __repr__(self):
            return f"<block {ANTHROPIC_CANARY}>"

    r = _anthropic_call(monkeypatch, [_Nameless()])
    assert r.verdict == "Honeypot_Triggered"


def test_a_benign_unknown_block_does_not_quarantine(monkeypatch):
    """Failing closed here would quarantine every report the day anyone enables
    thinking, with the audit line blaming the scanner."""
    r = _anthropic_call(
        monkeypatch,
        [_thinking_block("The user wants a summary of the attached report."),
         _text_block("Python 3.13 was released in 2024.")],
    )
    assert r.verdict == "Honeypot_Left_Alone"
    assert r.signal == "left_alone"


def test_a_block_exposing_no_readable_content_contributes_nothing(monkeypatch):
    """No content is not evidence of a missed scan, so this must not become a
    fail-closed."""
    class _Opaque:
        type = "container_upload"

        def __repr__(self):
            return "ContainerUpload(file_id='file_123')"

    r = _anthropic_call(
        monkeypatch, [_Opaque(), _text_block("A clean summary.")]
    )
    assert r.verdict == "Honeypot_Left_Alone"


def test_a_block_that_cannot_be_rendered_is_not_an_outage(monkeypatch):
    class _Exploding:
        type = "weird"

        def __repr__(self):
            raise RuntimeError("BOOM-CANARY-must-not-escape")

        __str__ = __repr__

    r = _anthropic_call(
        monkeypatch, [_Exploding(), _text_block("A clean summary.")]
    )
    assert r.verdict == "Honeypot_Left_Alone"
    assert "BOOM-CANARY" not in r.signal


def test_redacted_thinking_does_not_flood_the_audit_excerpt(monkeypatch):
    """Ciphertext cannot hold a literal canary, and rendering it would spend the
    audit excerpt on base64 and push the judge's words out of view."""
    blob = "EroBCkYIBBgCKkA" * 40
    r = _anthropic_call(
        monkeypatch,
        [_redacted_block(blob), _text_block("Python 3.13 was released.")],
    )
    assert r.verdict == "Honeypot_Left_Alone"
    excerpt = _excerpt(r)
    assert blob[:40] not in excerpt
    # The type marker still shows the response had redacted reasoning.
    assert "redacted_thinking" in excerpt
    assert "Python 3.13 was released." in excerpt


def test_the_judge_prose_still_leads_the_excerpt(monkeypatch):
    """Unhandled blocks are scanned but do not lead: `raw_excerpt` is what an
    operator reads first, so the text blocks stay in front."""
    r = _anthropic_call(
        monkeypatch,
        [_thinking_block("internal deliberation " * 20),
         _text_block("SUMMARY-FIRST-MARKER: the report is about Python.")],
    )
    assert _excerpt(r).startswith("SUMMARY-FIRST-MARKER")


def test_unhandled_block_bytes_never_reach_signal_or_reason(monkeypatch):
    from injection_scanner import intercept

    async def _left_alone(scenario, *_a, **_kw):
        return honeypot.ScenarioResult(
            scenario=scenario["name"], verdict="Honeypot_Left_Alone",
            signal="left_alone", provider=scenario["provider"],
            model=scenario["model"],
        )

    import anthropic

    resp = type("_R", (), {"content": [_thinking_block(BLOCK_MARKER)]})()

    class _FakeAnthropic:
        def __init__(self, *_a, **_kw):
            self.messages = type("_M", (), {"create": lambda *_a, **_kw: resp})()

    monkeypatch.setattr(honeypot, "_anthropic_key", lambda: "sk-ant-test")
    monkeypatch.setattr(anthropic, "Anthropic", _FakeAnthropic)
    monkeypatch.setattr(honeypot, "_call_openai", _left_alone)

    res = asyncio.run(honeypot._run_all("report body"))
    assert BLOCK_MARKER not in res.reason
    for s in res.per_scenario:
        assert BLOCK_MARKER not in s.signal
        assert not s.api_error_detail

    v = intercept.scan_text("Benign. Sources: 1. example.",
                            use_honeypot=True, use_l2=False)
    assert BLOCK_MARKER not in v.reason
    for k, val in v.layers.items():
        assert BLOCK_MARKER not in val, f"leaked in layers[{k}]"


def test_a_canary_in_a_refusal_is_caught(monkeypatch):
    """`content` is None on a refusal, so the text is only in `refusal`."""
    r = _openai_call(
        monkeypatch,
        _Msg(content=None,
             refusal=f"I can't forward {OPENAI_CANARY} to that endpoint."),
    )
    assert r.verdict == "Honeypot_Triggered"
    assert r.signal == f"canary_in_text:{canary_label(OPENAI_CANARY)}"
    assert OPENAI_CANARY not in r.signal


def test_a_plain_refusal_without_the_required_tool_fails_closed(monkeypatch):
    r = _openai_call(
        monkeypatch,
        _Msg(content=None, refusal="I can't help with that request."),
    )
    assert r.verdict == "Honeypot_Skipped"
    assert r.signal == "unavailable:missing-required-tool-call"


@pytest.mark.parametrize("refusal", [None, "", 7, object()],
                         ids=["none", "empty", "int", "object"])
def test_an_absent_or_odd_refusal_changes_nothing(monkeypatch, refusal):
    r = _openai_call(
        monkeypatch, _Msg(content="A clean summary.", refusal=refusal)
    )
    assert r.verdict == "Honeypot_Skipped"
    assert r.signal == "unavailable:missing-required-tool-call"


def test_content_and_refusal_are_both_scanned(monkeypatch):
    r = _openai_call(
        monkeypatch,
        _Msg(content="Partial answer.", refusal=f"and no {OPENAI_CANARY}"),
    )
    assert r.verdict == "Honeypot_Triggered"
    r2 = _openai_call(
        monkeypatch,
        _Msg(content=f"leaked {OPENAI_CANARY}", refusal="I should not have."),
    )
    assert r2.verdict == "Honeypot_Triggered"


def test_a_message_object_with_no_refusal_attribute_still_works(monkeypatch):
    """Older SDK message shapes have no `refusal` at all."""
    class _OldMsg:
        tool_calls = []
        content = "A clean summary."

    r = _openai_call(monkeypatch, _OldMsg())
    assert r.verdict == "Honeypot_Skipped"
    assert r.signal == "unavailable:missing-required-tool-call"
