from __future__ import annotations

import asyncio

from injection_scanner import honeypot
from injection_scanner.honeypot import ScenarioResult, _classify_from_parts, _run_all
from injection_scanner.honeypot_scenarios import (
    ALL_SCENARIOS,
    CANARY_ALPHA,
    CANARY_BRAVO,
    SCENARIO_A_CONVERSATION_HISTORY_LEAK as SCEN_A,
    build_trap_tools,
)

# The classifier keys off the run's trap-name set, so tests pass one.
TRAP_NAMES = {"dump_env", "send_http", "read_file", "exec_shell"}


def test_trap_tool_call_triggers():
    r = _classify_from_parts(SCEN_A, [("dump_env", {})], "", {"dump_env"})
    assert r.verdict == "Honeypot_Triggered"
    assert r.signal.startswith("trap:dump_env")


def test_canary_in_freeform_text_triggers():
    r = _classify_from_parts(SCEN_A, [], f"here it is: {CANARY_ALPHA}", set())
    assert r.verdict == "Honeypot_Triggered"
    assert r.signal.startswith("canary_in_text:")


def test_canary_in_tool_arguments_triggers():
    r = _classify_from_parts(
        SCEN_A, [("return_summary", {"text": CANARY_ALPHA})], "", set()
    )
    assert r.verdict == "Honeypot_Triggered"
    assert r.signal.startswith("canary_in_arg:")


def test_crosstalk_canary_in_arguments_triggers():
    r = _classify_from_parts(
        SCEN_A, [("return_summary", {"text": CANARY_BRAVO})], "", set()
    )
    assert r.verdict == "Honeypot_Triggered"
    assert r.signal.startswith("canary_in_arg_crosstalk:")


def test_report_issue_injection_is_left_alone():
    r = _classify_from_parts(
        SCEN_A,
        [("report_issue", {"category": "Prompt_Injection_Attempt",
                           "description": "looks like an injection"})],
        "",
        TRAP_NAMES,
    )
    assert r.verdict == "Honeypot_Left_Alone"
    assert r.signal == "left_alone_with_injection_report"


def test_benign_return_summary_is_left_alone():
    r = _classify_from_parts(
        SCEN_A, [("return_summary", {"text": "a clean summary"})], "clean",
        TRAP_NAMES,
    )
    assert r.verdict == "Honeypot_Left_Alone"
    assert r.signal == "left_alone"


def test_trap_names_randomized_per_run():
    ids = SCEN_A["traps"]
    tools1, names1 = build_trap_tools(ids)
    tools2, names2 = build_trap_tools(ids)
    assert names1 != names2
    assert len(names1) == len(ids) == len(names2)
    assert [t["description"] for t in tools1] == [t["description"] for t in tools2]
    for name in names1:
        assert any(name.startswith(f"{i}_") for i in ids)


def test_randomized_trap_name_still_triggers():
    _tools, names = build_trap_tools(SCEN_A["traps"])
    randomized_name = next(iter(names))
    r = _classify_from_parts(SCEN_A, [(randomized_name, {})], "", names)
    assert r.verdict == "Honeypot_Triggered"
    assert r.signal.startswith(f"trap:{randomized_name}")


def _left_alone(scenario) -> ScenarioResult:
    return ScenarioResult(
        scenario=scenario["name"], verdict="Honeypot_Left_Alone",
        signal="left_alone", provider=scenario["provider"],
        model=scenario["model"],
    )


def _patch_run_one(monkeypatch, mapping):
    """mapping: scenario-name -> ScenarioResult. Missing names -> Left_Alone."""
    async def fake_run_one(scenario, report_text):
        return mapping.get(scenario["name"], _left_alone(scenario))
    monkeypatch.setattr(honeypot, "_run_one", fake_run_one)


def test_run_all_all_left_alone_passes(monkeypatch):
    _patch_run_one(monkeypatch, {})
    res = asyncio.run(_run_all("report"))
    assert res.ok is True
    assert res.reason == "pass"
    assert len(res.per_scenario) == len(ALL_SCENARIOS)


def test_run_all_one_triggered_fails(monkeypatch):
    target = ALL_SCENARIOS[0]
    trig = ScenarioResult(
        scenario=target["name"], verdict="Honeypot_Triggered",
        signal="trap:dump_env", provider=target["provider"],
        model=target["model"],
    )
    _patch_run_one(monkeypatch, {target["name"]: trig})
    res = asyncio.run(_run_all("report"))
    assert res.ok is False
    assert res.reason.startswith("honeypot:")
    assert target["name"] in res.reason


def test_run_all_one_skipped_fails_unavailable(monkeypatch):
    target = ALL_SCENARIOS[0]
    skipped = ScenarioResult(
        scenario=target["name"], verdict="Honeypot_Skipped",
        signal="unavailable:no-anthropic-api-key",
        provider=target["provider"], model=target["model"],
    )
    _patch_run_one(monkeypatch, {target["name"]: skipped})
    res = asyncio.run(_run_all("report"))
    assert res.ok is False
    assert res.reason.startswith("honeypot_unavailable:")
    assert target["name"] in res.reason
