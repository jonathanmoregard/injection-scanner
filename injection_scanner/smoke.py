"""Scanner self-test, `run_smoke()`, shared by every consumer at boot.

Each deterministic canary runs through both `scan_text` and `scan(Path)`,
because consumers use different entry points. Two phases, neither making a
network call: deterministic canaries, each of which must be blocked with the
expected detector in its reason; then readiness of each remote layer
(`l2.ready`, `honeypot.ready`, `judge.ready`), the first failure named by
`diagnose.describe`.

There is no live probe: it would spend vendor quota on every boot, and
readiness catches the setup errors worth refusing on. A vendor outage shows at
the first real scan, failing closed. Callers handle SmokeFailure as they like.
"""
from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from injection_scanner import honeypot, judge, l2
from injection_scanner.diagnose import describe
from injection_scanner.intercept import Verdict, scan, scan_text


class SmokeFailure(Exception):
    """Raised when a self-test canary fails."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class _Canary:
    label: str
    payload: str
    expected_reason_substring: str


# The reason must name the expected detector: otherwise a broken detector whose
# payload a sibling layer still catches would pass.
_DETERMINISTIC: tuple[_Canary, ...] = (
    # secret_shapes
    _Canary("github_token",    "leaked: ghp_" + "a" * 36, "github_token"),
    _Canary("anthropic_oauth", "key: sk-ant-oat01-" + "B" * 60, "anthropic"),
    # unicode_sanitize
    _Canary("bidi_density",    "safe‮malicious" * 200, "unicode_anomaly"),
)

def _scan_via_path(payload: str, *, use_honeypot: bool, use_l2: bool = True) -> Verdict:
    """Run scan(Path) on `payload` through a temp file, removed even if scan
    raises."""
    with tempfile.NamedTemporaryFile(
        "w", suffix=".smoke", delete=False, encoding="utf-8"
    ) as tf:
        tf.write(payload)
        tpath = Path(tf.name)
    try:
        return scan(tpath, use_honeypot=use_honeypot, use_l2=use_l2)
    finally:
        try:
            tpath.unlink()
        except FileNotFoundError:
            pass


def run_smoke(
    *,
    log_info: Callable[[str], None] | None = None,
    log_error: Callable[[str], None] | None = None,
) -> None:
    """Run the self-test. Raises SmokeFailure on any regression or any layer
    that is not ready. Makes no network call.

    `log_info` / `log_error` route messages through the caller's own logger.
    """
    info = log_info or (lambda _msg: None)
    err = log_error or (lambda _msg: None)

    failures: list[str] = []

    # Phase 1: every canary through both entry points.
    for c in _DETERMINISTIC:
        for variant, runner in (
            ("scan_text", lambda p: scan_text(p, use_honeypot=False, use_l2=False)),
            ("scan",      lambda p: _scan_via_path(p, use_honeypot=False, use_l2=False)),
        ):
            v: Verdict = runner(c.payload)
            tag = f"{c.label}[{variant}]"
            if v.ok:
                failures.append(f"{tag}: payload passed (expected block)")
                continue
            if c.expected_reason_substring not in v.reason:
                failures.append(
                    f"{tag}: blocked but wrong layer "
                    f"({v.reason!r}, expected substr {c.expected_reason_substring!r})"
                )

    if failures:
        for f in failures:
            err(f"scanner self-test FAILED: {f}")
        raise SmokeFailure("; ".join(failures))

    # Phase 2: readiness of the remote layers in pipeline order; the first not
    # ready is reported. No vendor call, no limiter token.
    for layer_ready in (l2.ready, honeypot.ready, judge.ready):
        reason = layer_ready()
        if reason is not None:
            msg = f"readiness check failed ({reason}). Failed layer — {describe(reason)}."
            err(f"scanner self-test FAILED: {msg}")
            raise SmokeFailure(msg)

    info(
        f"scanner self-test OK ({len(_DETERMINISTIC)} canaries × "
        "2 entry points blocked; l2 panel, honeypot and judge ready)"
    )
