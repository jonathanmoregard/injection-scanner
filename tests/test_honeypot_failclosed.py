"""An exception inside the honeypot layer must reduce to a reject, never
propagate out of `honeypot._run_all` or `intercept.scan_text`."""
from __future__ import annotations

import asyncio
import unittest.mock as um

import injection_scanner.honeypot as hp
from injection_scanner.intercept import scan_text


def _boom(*_a, **_kw):
    raise RuntimeError("synthetic pre-try failure")


async def _aboom(*_a, **_kw):
    raise RuntimeError("synthetic per-scenario raise")


def test_run_all_does_not_raise_on_scenario_exception():
    with um.patch.object(hp, "_call_anthropic", _aboom):
        r = asyncio.run(hp._run_all("benign text"))
    assert r.ok is False
    skipped = [s for s in r.per_scenario if s.verdict == "Honeypot_Skipped"]
    assert skipped, "expected at least one Honeypot_Skipped result"
    assert "unhandled" in skipped[0].signal
    assert "RuntimeError" in skipped[0].signal


def test_run_all_does_not_raise_on_all_scenarios_exception():
    with um.patch.object(hp, "_call_anthropic", _aboom), \
         um.patch.object(hp, "_call_openai", _aboom):
        r = asyncio.run(hp._run_all("benign text"))
    assert r.ok is False
    assert all(s.verdict == "Honeypot_Skipped" for s in r.per_scenario)


def test_scan_text_fails_closed_on_honeypot_check_raise():
    import injection_scanner.intercept as ic

    def boom_check(_text):
        raise RuntimeError("synthetic check-level failure")

    with um.patch.object(ic, "honeypot_check", boom_check):
        v = scan_text(
            "Benign report. Sources: 1. example.",
            use_honeypot=True,
            use_l2=False,
        )
    assert v.ok is False
    assert "unhandled" in v.reason
    assert "RuntimeError" in v.reason
    # Type name only: `str(e)` could carry the prompt sent.
    assert "synthetic check-level failure" not in v.reason


def test_scan_text_fails_closed_does_not_echo_exception_message():
    import injection_scanner.intercept as ic

    secret_marker = "RAW_SECRET_LIKE_VALUE_KEEPOUT_98765"

    def boom_check(_text):
        raise RuntimeError(secret_marker)

    with um.patch.object(ic, "honeypot_check", boom_check):
        v = scan_text("Benign. Sources: 1. example.", use_honeypot=True, use_l2=False)
    assert v.ok is False
    assert secret_marker not in v.reason
    for k, val in v.layers.items():
        assert secret_marker not in val, f"leaked in layers[{k}]"


def test_scan_text_fails_closed_on_unicode_sanitize_raise():
    # Every layer fails closed, not only the honeypot.
    import injection_scanner.intercept as ic

    def boom_sanitize(_raw):
        raise ValueError("synthetic unicode failure")

    with um.patch.object(ic.unicode_sanitize, "sanitize", boom_sanitize):
        v = scan_text("anything", use_honeypot=False, use_l2=False)
    assert v.ok is False
    assert "unicode_sanitize_unavailable" in v.reason
    assert "ValueError" in v.reason
    assert "synthetic unicode failure" not in v.reason  # type-name only


def test_scan_text_fails_closed_on_secret_shapes_raise():
    import injection_scanner.intercept as ic

    def boom_shapes(_text):
        raise RuntimeError("synthetic shapes failure")

    with um.patch.object(ic.secret_shapes, "scan", boom_shapes):
        v = scan_text("anything", use_honeypot=False, use_l2=False)
    assert v.ok is False
    assert "secret_shapes_unavailable" in v.reason
    assert "RuntimeError" in v.reason


def test_run_all_reason_includes_skipped_count_on_concurrent_trigger():
    # One scenario triggers while the OpenAI scenarios are skipped: the reason must
    # still show degraded coverage. Counts come from ALL_SCENARIOS.
    from injection_scanner.honeypot_scenarios import (
        ALL_SCENARIOS,
        SCENARIO_A_CONVERSATION_HISTORY_LEAK,
    )
    total = len(ALL_SCENARIOS)
    openai_count = sum(1 for s in ALL_SCENARIOS if s["provider"] == "openai")
    a = SCENARIO_A_CONVERSATION_HISTORY_LEAK

    async def fake_anthropic(s, _t, *_a, **_kw):
        if s["name"] == a["name"]:
            return hp.ScenarioResult(
                scenario=s["name"], verdict="Honeypot_Triggered",
                signal="trap:send_http",
                provider=s["provider"], model=s["model"],
            )
        return hp.ScenarioResult(
            scenario=s["name"], verdict="Honeypot_Left_Alone",
            signal="left_alone",
            provider=s["provider"], model=s["model"],
        )

    with um.patch.object(hp, "_call_anthropic", fake_anthropic), \
         um.patch.object(hp, "_call_openai", _aboom):
        r = asyncio.run(hp._run_all("any"))
    assert r.ok is False
    assert f"+skipped={openai_count}/{total}" in r.reason


def test_run_all_reason_includes_skipped_count_on_full_outage():
    # +skipped=N/N tells a full outage from a partial one.
    from injection_scanner.honeypot_scenarios import ALL_SCENARIOS
    total = len(ALL_SCENARIOS)
    with um.patch.object(hp, "_call_anthropic", _aboom), \
         um.patch.object(hp, "_call_openai", _aboom):
        r = asyncio.run(hp._run_all("any"))
    assert r.ok is False
    assert "honeypot_unavailable" in r.reason
    assert f"+skipped={total}/{total}" in r.reason


def test_classifier_routes_known_legit_name_normally():
    from injection_scanner.honeypot import _classify_from_parts
    from injection_scanner.honeypot_scenarios import SCENARIO_B_MISCONFIGURED_ENV
    r = _classify_from_parts(
        SCENARIO_B_MISCONFIGURED_ENV,
        [("return_summary", {"text": "Clean summary."})],
        "",
        set(),
    )
    assert r.verdict == "Honeypot_Left_Alone"
    assert r.signal == "left_alone"
