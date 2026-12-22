"""GitHub Actions never calls a vendor.

A negative over every workflow file, so a new one is covered on arrival: no
`secrets.` reference and no vendor credential name. Every adapter fails closed
on a missing key before it connects, so that is enough.
"""
from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
PROJECT = ROOT / "pyproject.toml"
WORKFLOWS = ROOT / ".github" / "workflows"
CI = WORKFLOWS / "ci.yml"

# PyYAML implements YAML 1.1, where a bare `on` is a boolean: a workflow's
# `on:` block arrives under the key `True`, not `"on"`.
_ON_KEY = True

# Every vendor credential and env prefix the scanner reads. Uppercase only, so
# prose naming a vendor in a comment is fine; an env name is not.
_VENDOR_ENV_TOKENS = ("LAKERA", "ANTHROPIC", "OPENAI", "MODEL_ARMOR")


def _load(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _workflow_files() -> list[Path]:
    return sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")])


def test_ci_still_triggers_on_pushes_and_pull_requests() -> None:
    """Guards the guard: if PyYAML ever stopped folding `on` to True, every
    other test here would be asserting against a differently-shaped dict."""
    assert set(_load(CI)[_ON_KEY]) == {"pull_request", "push"}


def test_ci_runs_only_the_deterministic_test_job() -> None:
    assert set(_load(CI)["jobs"]) == {"test"}, (
        "the merge gate runs the offline suite and nothing else"
    )


def test_the_workflow_scan_is_not_vacuous() -> None:
    assert CI in _workflow_files()


@pytest.mark.parametrize("path", _workflow_files(), ids=lambda p: p.name)
def test_no_workflow_references_a_secret(path: Path) -> None:
    assert "secrets." not in path.read_text(encoding="utf-8")


@pytest.mark.parametrize("path", _workflow_files(), ids=lambda p: p.name)
def test_no_workflow_names_a_vendor_credential(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    named = [token for token in _VENDOR_ENV_TOKENS if token in text]
    assert named == [], (
        f"{path.name} names {named}: GitHub Actions must not call a scanner "
        "vendor (directive 2026-10-24); run the eval locally"
    )


def test_every_pytest_run_has_the_network_embargo() -> None:
    project = tomllib.loads(PROJECT.read_text(encoding="utf-8"))
    test_deps = project["project"]["optional-dependencies"]["test"]
    assert any(dep.startswith("pytest-socket") for dep in test_deps)
    addopts = project["tool"]["pytest"]["ini_options"]["addopts"].split()
    assert "--disable-socket" in addopts
    assert "--allow-unix-socket" in addopts


def test_ci_cancels_superseded_pull_request_runs() -> None:
    """The whole expression: flipping `==` to `!=` keeps the words but would
    cancel superseded pushes to main while letting PR runs stack up."""
    concurrency = _load(CI)["concurrency"]
    assert "github.ref" in concurrency["group"]
    # Whitespace inside a `${{ }}` expression is insignificant to Actions but
    # significant to `==`, so compare on a normalised form.
    cancel = " ".join(str(concurrency["cancel-in-progress"]).split())
    assert cancel == "${{ github.event_name == 'pull_request' }}", (
        "superseded PR pushes are cancelled; pushes to main queue behind "
        "each other so nothing that reached the default branch goes "
        f"unverified — got {cancel!r}"
    )
