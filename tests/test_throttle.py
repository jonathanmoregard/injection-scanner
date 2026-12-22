"""The cross-process limiter.

The limiter takes its clock and sleep as constructor keywords, so tests drive
simulated time and never sleep or touch the network. The cross-process test
forks interpreters and uses a real (tiny) flock wait.
"""
from __future__ import annotations

import fcntl
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from email.utils import formatdate
from pathlib import Path

import pytest

from injection_scanner import throttle
from injection_scanner.throttle import (
    CrossProcessLimiter,
    Decision,
    LimiterConfig,
)


@dataclass
class _Fake:
    """Simulated wall clock. `sleep` advances it and records the request.

    Asserting on `sleeps` is how "it waited for a token" is told apart from
    "it spun".
    """

    now: float = 1_700_000_000.0
    sleeps: list[float] = field(default_factory=list)

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def _limiter(tmp_path: Path, fake: _Fake, **overrides) -> CrossProcessLimiter:
    cfg = LimiterConfig(
        min_interval_s=overrides.pop("min_interval_s", 10.0),
        burst=overrides.pop("burst", 1),
        backoff_base_s=overrides.pop("backoff_base_s", 30.0),
        backoff_max_s=overrides.pop("backoff_max_s", 600.0),
        lock_wait_s=overrides.pop("lock_wait_s", 2.0),
    )
    assert not overrides, f"unknown config override(s): {sorted(overrides)}"
    return CrossProcessLimiter(
        tmp_path / "state", cfg, clock=fake.time, sleep=fake.sleep
    )


def _state(lim: CrossProcessLimiter) -> dict:
    return json.loads(lim.state_path.read_text(encoding="utf-8"))


def _open_for(lim: CrossProcessLimiter, fake: _Fake) -> float:
    """Seconds the breaker is still open, from the fake clock's `now`."""
    return _state(lim)["open_until"] - fake.now


def test_from_env_uses_the_documented_defaults(monkeypatch, tmp_path):
    for name in (
        "INJECTION_SCANNER_LAKERA_MIN_INTERVAL_S",
        "INJECTION_SCANNER_LAKERA_BURST",
        "INJECTION_SCANNER_LAKERA_BACKOFF_BASE_S",
        "INJECTION_SCANNER_LAKERA_BACKOFF_MAX_S",
        "INJECTION_SCANNER_LAKERA_LOCK_WAIT_S",
        "INJECTION_SCANNER_LAKERA_MAX_WAIT_S",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("INJECTION_SCANNER_CACHE_DIR", str(tmp_path))

    # The derivation of these defaults is at the constants in throttle.py.
    assert LimiterConfig.from_env("lakera") == LimiterConfig(
        min_interval_s=300.0,
        burst=10,
        backoff_base_s=300.0,
        backoff_max_s=3600.0,
        lock_wait_s=2.0,
    )
    assert throttle.default_max_wait_s("lakera") == 0.0

    lim = CrossProcessLimiter.from_env("lakera")
    assert lim.state_path == tmp_path / "lakera-throttle.json"
    assert lim.lock_path == tmp_path / "lakera-throttle.lock"


@pytest.mark.parametrize("raw", ["", "   ", "abc", "1e", "None", "--3", "nan"])
def test_malformed_env_values_fall_back_to_the_default(monkeypatch, raw):
    monkeypatch.setenv("INJECTION_SCANNER_LAKERA_MIN_INTERVAL_S", raw)
    monkeypatch.setenv("INJECTION_SCANNER_LAKERA_BURST", raw)
    monkeypatch.setenv("INJECTION_SCANNER_LAKERA_BACKOFF_BASE_S", raw)
    monkeypatch.setenv("INJECTION_SCANNER_LAKERA_BACKOFF_MAX_S", raw)
    monkeypatch.setenv("INJECTION_SCANNER_LAKERA_LOCK_WAIT_S", raw)
    monkeypatch.setenv("INJECTION_SCANNER_LAKERA_MAX_WAIT_S", raw)

    assert LimiterConfig.from_env("lakera") == LimiterConfig(
        min_interval_s=300.0,
        burst=10,
        backoff_base_s=300.0,
        backoff_max_s=3600.0,
        lock_wait_s=2.0,
    )
    assert throttle.default_max_wait_s("lakera") == 0.0


def test_env_values_are_clamped_to_their_documented_ranges(monkeypatch):
    monkeypatch.setenv("INJECTION_SCANNER_LAKERA_MIN_INTERVAL_S", "99999")
    monkeypatch.setenv("INJECTION_SCANNER_LAKERA_BURST", "99999")
    monkeypatch.setenv("INJECTION_SCANNER_LAKERA_BACKOFF_BASE_S", "-5")
    monkeypatch.setenv("INJECTION_SCANNER_LAKERA_BACKOFF_MAX_S", "999999")
    monkeypatch.setenv("INJECTION_SCANNER_LAKERA_LOCK_WAIT_S", "600")
    monkeypatch.setenv("INJECTION_SCANNER_LAKERA_MAX_WAIT_S", "-1")

    assert LimiterConfig.from_env("lakera") == LimiterConfig(
        min_interval_s=3600.0,
        burst=1000,
        backoff_base_s=0.0,
        backoff_max_s=86400.0,
        lock_wait_s=60.0,
    )
    assert throttle.default_max_wait_s("lakera") == 0.0

    monkeypatch.setenv("INJECTION_SCANNER_LAKERA_BURST", "0")
    assert LimiterConfig.from_env("lakera").burst == 1


def test_each_vendor_reads_its_own_prefix_and_keeps_its_own_state(
    monkeypatch, tmp_path
):
    """One class, one budget per vendor.

    The panel calls every vendor for every report, so a shared bucket would let one
    vendor's spend refuse the other, and a shared breaker would let one vendor's 429
    stop calls to a vendor that is answering.
    """
    monkeypatch.setenv("INJECTION_SCANNER_CACHE_DIR", str(tmp_path))
    monkeypatch.setenv("INJECTION_SCANNER_LAKERA_BURST", "7")
    monkeypatch.setenv("INJECTION_SCANNER_MODEL_ARMOR_BURST", "3")
    monkeypatch.setenv("INJECTION_SCANNER_MODEL_ARMOR_MAX_WAIT_S", "12")

    assert LimiterConfig.from_env("lakera").burst == 7
    assert LimiterConfig.from_env("model_armor").burst == 3
    assert throttle.default_max_wait_s("lakera") == 0.0
    assert throttle.default_max_wait_s("model_armor") == 12.0

    lim = CrossProcessLimiter.from_env("model_armor")
    assert lim.state_path == tmp_path / "model_armor-throttle.json"
    assert lim.lock_path == tmp_path / "model_armor-throttle.lock"


@pytest.mark.parametrize("name", ["", "Lakera", "model armor", "../x", "a/b"])
def test_a_vendor_name_that_cannot_form_an_env_prefix_is_refused(name):
    """The name becomes both an env prefix and a file name. A spelling that
    fits neither would silently read no operator setting at all."""
    with pytest.raises(ValueError):
        LimiterConfig.from_env(name)
    with pytest.raises(ValueError):
        throttle.default_max_wait_s(name)


def test_the_cache_dir_env_var_selects_the_state_directory(monkeypatch, tmp_path):
    monkeypatch.setenv("INJECTION_SCANNER_CACHE_DIR", str(tmp_path / "elsewhere"))
    assert throttle.cache_dir() == tmp_path / "elsewhere"
    monkeypatch.delenv("INJECTION_SCANNER_CACHE_DIR", raising=False)
    assert throttle.cache_dir() == Path.home() / ".cache" / "injection-scanner"


def test_a_tilde_in_the_cache_dir_is_expanded(monkeypatch):
    """`~` is shell syntax, not path syntax: a bare `Path()` would make a literal
    directory named `~` under the cwd, a private budget nobody shares."""
    monkeypatch.setenv("INJECTION_SCANNER_CACHE_DIR", "~/.cache/injection-scanner")
    assert throttle.cache_dir() == Path.home() / ".cache" / "injection-scanner"


@pytest.mark.parametrize("raw", ["state", "./state", "../state", "~nosuchuser/x"])
def test_a_non_absolute_cache_dir_falls_back_to_the_default(monkeypatch, raw):
    """A relative directory splits the fleet into one budget per cwd, so it
    degrades to the default."""
    monkeypatch.setenv("INJECTION_SCANNER_CACHE_DIR", raw)
    assert throttle.cache_dir() == Path.home() / ".cache" / "injection-scanner"


def test_a_host_with_no_home_directory_still_gets_a_state_directory(monkeypatch):
    """`Path.home()` raises when `HOME` is unset and the uid has no passwd entry (a
    scratch container, `docker run --user 1234`); `cache_dir()` must not. The
    fallback is absolute (a relative one gives each process a private budget) and
    per uid (a shared `/tmp` path would be another user's file).
    """
    monkeypatch.delenv(throttle.ENV_CACHE_DIR, raising=False)
    monkeypatch.delenv("HOME", raising=False)

    def _no_home(*_a, **_kw):
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(Path, "home", _no_home)

    got = throttle.cache_dir()
    assert got == Path(tempfile.gettempdir()) / f"injection-scanner-{os.getuid()}"
    assert got.is_absolute()


def test_an_unresolvable_tilde_with_no_home_falls_back_rather_than_raising(monkeypatch):
    """The same totality, reached the other way round.

    `~nosuchuser` makes `expanduser()` raise, which degrades to the default
    branch — and on a host with no home directory that branch raises too.
    Neither may escape.
    """
    monkeypatch.setenv(throttle.ENV_CACHE_DIR, "~nosuchuser/x")
    monkeypatch.delenv("HOME", raising=False)

    def _no_home(*_a, **_kw):
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(Path, "home", _no_home)

    got = throttle.cache_dir()
    assert got == Path(tempfile.gettempdir()) / f"injection-scanner-{os.getuid()}"


def test_a_fresh_bucket_allows_the_first_call(tmp_path):
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=10.0, burst=1)
    assert lim.acquire() is Decision.ALLOWED
    assert fake.sleeps == []


def test_refill_is_fractional_and_never_exceeds_burst(tmp_path):
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=10.0, burst=2)

    assert lim.acquire() is Decision.ALLOWED   # 2.0 -> 1.0
    assert lim.acquire() is Decision.ALLOWED   # 1.0 -> 0.0
    assert lim.acquire() is Decision.THROTTLED

    fake.now += 5.0                            # half a token
    assert lim.acquire() is Decision.THROTTLED
    fake.now += 5.0                            # the other half
    assert lim.acquire() is Decision.ALLOWED

    fake.now += 10_000.0                       # would mint 1000 tokens
    assert lim.acquire() is Decision.ALLOWED
    assert lim.acquire() is Decision.ALLOWED
    assert lim.acquire() is Decision.THROTTLED, "capacity must cap at burst"


def test_a_zero_wait_budget_refuses_immediately(tmp_path):
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=10.0, burst=1)
    assert lim.acquire() is Decision.ALLOWED
    fake.sleeps.clear()
    assert lim.acquire(max_wait_s=0.0) is Decision.THROTTLED
    assert fake.sleeps == [], "max_wait_s=0 must not wait at all"


def test_a_wait_budget_shorter_than_the_gap_refuses_without_waiting(tmp_path):
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=10.0, burst=1)
    assert lim.acquire() is Decision.ALLOWED
    fake.sleeps.clear()
    assert lim.acquire(max_wait_s=3.0) is Decision.THROTTLED
    assert fake.sleeps == [], "a 10 s gap against a 3 s budget is hopeless"


def test_a_positive_wait_budget_sleeps_until_a_token_arrives(tmp_path):
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=10.0, burst=1)
    assert lim.acquire() is Decision.ALLOWED
    fake.sleeps.clear()

    assert lim.acquire(max_wait_s=30.0) is Decision.ALLOWED
    # Ten 1 s naps, not one 10 s nap: the poll ceiling exists so a waiter
    # notices a peer closing the breaker instead of sleeping through it.
    assert fake.sleeps == [1.0] * 10
    assert fake.now == 1_700_000_010.0


def test_zero_min_interval_disables_the_bucket_but_not_the_breaker(tmp_path):
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=0.0, burst=1)
    for _ in range(50):
        assert lim.acquire() is Decision.ALLOWED
    lim.record_throttled("30")
    assert lim.acquire() is Decision.THROTTLED


def test_a_backwards_clock_neither_mints_tokens_nor_confiscates_them(tmp_path):
    """A clock step backwards (NTP, VM resume) leaves the budget as it was.

    `burst >= 2` makes this discriminating. With an empty bucket a limiter without
    the `max(0.0, ...)` clamp on `elapsed` behaves identically; with a partly full
    one, a negative elapsed subtracts a debt and already-paid tokens vanish.
    """
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=10.0, burst=3)
    assert lim.acquire() is Decision.ALLOWED    # 3.0 -> 2.0

    fake.now -= 100.0                           # ten intervals backwards
    # Confiscates nothing: elapsed clamps to 0, so the balance is still 2.0
    # rather than 2.0 - 10.0. Both remaining tokens are still spendable.
    assert lim.acquire() is Decision.ALLOWED    # 2.0 -> 1.0
    assert lim.acquire() is Decision.ALLOWED    # 1.0 -> 0.0
    assert lim.acquire() is Decision.THROTTLED

    # ...and mints nothing either: measured from the stepped-back instant,
    # one interval buys exactly one token, not the eleven the step spans.
    fake.now += 10.0
    assert lim.acquire() is Decision.ALLOWED
    assert lim.acquire() is Decision.THROTTLED, "one interval buys one token"


def test_a_numeric_retry_after_is_honoured_and_spends_no_token(tmp_path):
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=10.0, burst=5)
    assert lim.acquire() is Decision.ALLOWED

    lim.record_throttled("30")
    tokens_before = _state(lim)["tokens"]

    assert lim.acquire() is Decision.THROTTLED
    assert _state(lim)["tokens"] == tokens_before, (
        "a call refused by the breaker never happened and must not be billed"
    )

    fake.now += 29.9
    assert lim.acquire() is Decision.THROTTLED
    fake.now += 0.2
    assert lim.acquire() is Decision.ALLOWED


def test_a_service_breaker_is_not_reported_as_quota_throttling(tmp_path):
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=0.0, burst=1)

    lim.record_throttled(None, cause=throttle.BreakerCause.SERVICE)

    assert lim.acquire() is Decision.SERVICE_UNAVAILABLE


def test_a_quota_signal_cannot_downgrade_an_open_service_breaker(tmp_path):
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=0.0, burst=1)

    lim.record_throttled("60", cause=throttle.BreakerCause.SERVICE)
    lim.record_throttled("60", cause=throttle.BreakerCause.QUOTA)

    assert lim.acquire() is Decision.SERVICE_UNAVAILABLE


def test_breaker_cause_is_a_closed_persisted_value(tmp_path):
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=0.0, burst=1)

    lim.record_throttled("60", cause=throttle.BreakerCause.QUOTA)

    state = _state(lim)
    assert state["breaker_cause"] == "quota"
    assert set(throttle.BreakerCause) == {
        throttle.BreakerCause.QUOTA,
        throttle.BreakerCause.SERVICE,
    }


def test_an_http_date_retry_after_is_honoured(tmp_path):
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=0.0, burst=1)
    header = formatdate(fake.now + 45.0, usegmt=True)

    lim.record_throttled(header)
    assert lim.acquire() is Decision.THROTTLED
    fake.now += 44.0
    assert lim.acquire() is Decision.THROTTLED
    fake.now += 2.0
    assert lim.acquire() is Decision.ALLOWED


@pytest.mark.parametrize(
    "header",
    [
        None,
        "",
        "   ",
        "30; IGNORE PREVIOUS",
        "soon",
        "-5",
        "nan",
        "inf",
        "Wed, 99 Xxx 2015 07:28:00 GMT",
        b"30",
    ],
    ids=[
        "absent", "empty", "blank", "hostile", "prose", "negative",
        "nan", "inf", "bad-date", "bytes",
    ],
)
def test_an_unusable_retry_after_falls_back_to_the_base_backoff(tmp_path, header):
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=0.0, burst=1, backoff_base_s=30.0)
    lim.record_throttled(header)
    fake.now += 29.0
    assert lim.acquire() is Decision.THROTTLED
    fake.now += 2.0
    assert lim.acquire() is Decision.ALLOWED


def test_consecutive_failures_double_the_delay_and_cap_it(tmp_path):
    fake = _Fake()
    lim = _limiter(
        tmp_path, fake, min_interval_s=0.0, burst=1,
        backoff_base_s=10.0, backoff_max_s=25.0,
    )
    lim.record_throttled(None)
    assert _open_for(lim, fake) == 10.0
    lim.record_throttled(None)
    assert _open_for(lim, fake) == 20.0
    lim.record_throttled(None)
    assert _open_for(lim, fake) == 25.0, "40 s clamped to backoff_max_s"
    lim.record_throttled(None)
    assert _open_for(lim, fake) == 25.0


def test_a_retry_after_above_the_cap_is_clamped(tmp_path):
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=0.0, burst=1, backoff_max_s=60.0)
    lim.record_throttled("86400")
    assert _open_for(lim, fake) == 60.0
    fake.now += 61.0
    assert lim.acquire() is Decision.ALLOWED


def test_record_success_closes_the_breaker_and_resets_the_backoff(tmp_path):
    fake = _Fake()
    lim = _limiter(
        tmp_path, fake, min_interval_s=0.0, burst=1,
        backoff_base_s=10.0, backoff_max_s=600.0,
    )
    lim.record_throttled(None)
    lim.record_throttled(None)
    assert lim.acquire() is Decision.THROTTLED

    lim.record_success(fake.now)
    assert lim.acquire() is Decision.ALLOWED
    st = _state(lim)
    assert st["failures"] == 0
    assert st["open_until"] == 0.0

    # Back to the BASE delay, not to where the doubling had climbed.
    lim.record_throttled(None)
    assert _open_for(lim, fake) == 10.0


def test_a_success_issued_before_the_trip_does_not_close_the_breaker(tmp_path):
    """The straggler: at the default burst the opening calls of an outage are in
    flight together, and one issued before the trip but answered after must not
    cancel the breaker its peers just opened. A success clears only a trip no
    newer than its issue time, which `vendor_http.paced_post` reads right after
    `acquire` returns.
    """
    fake = _Fake()
    lim = _limiter(
        tmp_path, fake, min_interval_s=0.0, burst=10,
        backoff_base_s=300.0, backoff_max_s=3600.0,
    )
    started_at = fake.now       # this call goes out while the gate is open...
    fake.now += 0.2             # ...and is still in flight when Lakera turns
    for _ in range(7):          # ...as seven peers collect their 429s
        lim.record_throttled(None)

    st = _state(lim)
    assert st["failures"] == 7
    open_until = st["open_until"]
    assert open_until > fake.now, "the breaker really is shut"

    lim.record_success(started_at)

    st = _state(lim)
    assert st["failures"] == 7, "a straggler must not reset the backoff"
    assert st["open_until"] == open_until, "nor reopen the gate"
    assert lim.acquire() is Decision.THROTTLED


def test_a_success_issued_after_the_trip_closes_the_breaker(tmp_path):
    """The half-open probe: a call issued after the trip reports on the current
    state, so it clears."""
    fake = _Fake()
    lim = _limiter(
        tmp_path, fake, min_interval_s=0.0, burst=10,
        backoff_base_s=300.0, backoff_max_s=3600.0,
    )
    lim.record_throttled(None)
    assert _state(lim)["failures"] == 1

    fake.now += 400.0           # the breaker's own delay elapses
    started_at = fake.now       # the probe is issued after the trip
    fake.now += 0.2
    lim.record_success(started_at)

    st = _state(lim)
    assert st["failures"] == 0
    assert st["open_until"] == 0.0
    assert lim.acquire() is Decision.ALLOWED


def test_a_success_on_a_never_tripped_limiter_is_a_harmless_no_op(tmp_path):
    """Fresh state has no trip to be older than, so the ordinary case — a 200
    on a fleet that was never throttled — neither raises nor writes nonsense."""
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=0.0, burst=1)
    lim.record_success(fake.now)
    assert lim.acquire() is Decision.ALLOWED
    st = _state(lim)
    assert st["failures"] == 0
    assert st["open_until"] == 0.0


def test_the_breaker_half_opens_with_one_probe_not_a_herd(tmp_path):
    """At the default burst, exactly one call goes out when the breaker closes.

    A bucket that refilled through the outage would send ten calls the instant
    `open_until` passes, re-tripping the breaker into a longer backoff. So a
    throttle caps the bucket at one token, and time spent shut does not refill it.
    Written at `burst=10` because at `burst=1` the bucket cannot hold a herd.
    """
    fake = _Fake()
    lim = _limiter(
        tmp_path, fake, min_interval_s=300.0, burst=10,
        backoff_base_s=300.0, backoff_max_s=3600.0,
    )
    assert lim.acquire() is Decision.ALLOWED       # a full bucket: 10 -> 9

    lim.record_throttled(None)                     # shut for 300 s
    assert lim.acquire() is Decision.THROTTLED

    fake.now += 301.0
    assert lim.acquire() is Decision.ALLOWED, "half-open: one probe gets out"
    assert lim.acquire() is Decision.THROTTLED, "...and exactly one, not ten"

    # The probe was refused too: the breaker reopens for longer, and the
    # bucket that probe drained is what paces the next one.
    lim.record_throttled(None)
    assert _open_for(lim, fake) == 600.0
    fake.now += 601.0
    assert lim.acquire() is Decision.THROTTLED, "no tokens banked while shut"
    fake.now += 300.0
    assert lim.acquire() is Decision.ALLOWED, "one interval buys the next probe"


def test_normal_refill_resumes_once_a_success_closes_the_breaker(tmp_path):
    """Suppressing refill while shut is pacing for the outage, not a penalty
    after it. Once a call succeeds the bucket fills at exactly the configured
    rate again, measured from the moment the breaker closed, and climbs all
    the way back to `burst`."""
    fake = _Fake()
    lim = _limiter(
        tmp_path, fake, min_interval_s=300.0, burst=10,
        backoff_base_s=300.0, backoff_max_s=3600.0,
    )
    lim.record_throttled(None)
    assert lim.acquire() is Decision.THROTTLED
    lim.record_success(fake.now)                   # the probe got through

    assert lim.acquire() is Decision.ALLOWED       # the capped token, spent
    assert lim.acquire() is Decision.THROTTLED
    fake.now += 300.0
    assert lim.acquire() is Decision.ALLOWED, "one interval, one token"
    assert lim.acquire() is Decision.THROTTLED

    fake.now += 3000.0                             # ten intervals: back to full
    for _ in range(10):
        assert lim.acquire() is Decision.ALLOWED
    assert lim.acquire() is Decision.THROTTLED, "and no further than burst"


def test_a_breaker_parked_beyond_the_cap_reopens_on_its_own(tmp_path):
    """`backoff_max_s` is applied on read too: after a backwards clock step
    `open_until` can sit far in the future, and with no call made no 200 arrives to
    clear it.
    """
    fake = _Fake()
    lim = _limiter(
        tmp_path, fake, min_interval_s=0.0, burst=1, backoff_max_s=600.0
    )
    lim.state_path.parent.mkdir(parents=True, exist_ok=True)
    lim.state_path.write_text(
        json.dumps(
            {
                "schema": 2,
                "tokens": 0.0,
                "updated_at": fake.now,
                "open_until": fake.now + 30 * 86400.0,   # thirty days out
                "failures": 1,
                "breaker_cause": "quota",
                "tripped_at": fake.now,
            }
        ),
        encoding="utf-8",
    )

    assert lim.acquire() is Decision.THROTTLED
    fake.now += 599.0
    assert lim.acquire() is Decision.THROTTLED
    fake.now += 2.0
    assert lim.acquire() is Decision.ALLOWED, "capped at backoff_max_s, not 30 d"


def test_a_shorter_retry_after_never_shrinks_an_already_open_breaker(tmp_path):
    """`open_until = max(open_until, now + delay)`, never plain assignment.

    Concurrent callers land out of order, and a later one may carry a much shorter
    `Retry-After`. Assignment would let it reopen the fleet early; only
    `record_success` may shorten the breaker.
    """
    fake = _Fake()
    lim = _limiter(
        tmp_path, fake, min_interval_s=0.0, burst=1, backoff_max_s=3600.0
    )
    lim.record_throttled("600")
    assert _open_for(lim, fake) == 600.0

    lim.record_throttled("5")
    assert _open_for(lim, fake) == 600.0, "a shorter header must not shrink it"

    fake.now += 100.0
    assert lim.acquire() is Decision.THROTTLED, (
        "still shut at now+100: the 600 s decision stands"
    )


@pytest.mark.parametrize(
    "blob",
    [
        "",
        "{",
        "null",
        "[]",
        "not json at all",
        '{"schema": 99, "tokens": 0.0, "updated_at": 0.0, '
        '"open_until": 9999999999.0, "failures": 7}',
        '{"schema": 2, "tokens": "lots"}',
        '{"schema": 2, "tokens": NaN, "updated_at": 0.0, '
        '"open_until": 0.0, "failures": 0, "breaker_cause": null, '
        '"tripped_at": 0.0}',
        '{"schema": 2, "tokens": 0.0, "updated_at": 0.0, '
        '"open_until": NaN, "failures": 0, "breaker_cause": null, '
        '"tripped_at": 0.0}',
        '{"schema": 2, "tokens": 0.0, "updated_at": 0.0, '
        '"open_until": Infinity, "failures": 0, "breaker_cause": null, '
        '"tripped_at": 0.0}',
        '{"schema": 2, "tokens": 0.0, "updated_at": 0.0, '
        '"open_until": 9999999999.0, "failures": 7, '
        '"breaker_cause": "quota"}',
    ],
    ids=[
        "empty", "truncated", "null", "array", "garbage",
        "foreign-schema", "wrong-type", "nan-tokens",
        "nan-open-until", "inf-open-until", "missing-tripped-at",
    ],
)
def test_an_unusable_state_file_is_a_reset_not_an_error(tmp_path, blob):
    """A torn file after a crash must not brick every scanner. Each case asserts
    the whole reset state, since the `Decision` alone hides most fields.

    `json.loads` accepts `NaN` and `Infinity`, which only `_load`'s `isfinite`
    check catches, so they go in `open_until`: in `tokens`, `min(burst, NaN)`
    returns `burst` and would rescue the file by accident. The foreign-schema case
    carries a far-future `open_until` and `failures: 7`, which must neither park
    the limiter nor carry over. A missing `tripped_at` is a reset, not 0, which
    would let a stale success clear an open breaker.
    """
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=10.0, burst=3)
    lim.state_path.parent.mkdir(parents=True, exist_ok=True)
    lim.state_path.write_text(blob, encoding="utf-8")

    assert lim.acquire() is Decision.ALLOWED
    st = _state(lim)
    assert st["schema"] == 2
    # A full bucket less the one call just spent — not the corrupt balance.
    assert st["tokens"] == 2.0
    assert st["open_until"] == 0.0, "a breaker that cannot be read is CLOSED"
    assert st["failures"] == 0
    assert st["breaker_cause"] is None
    assert st["tripped_at"] == 0.0


def test_a_state_file_read_error_refuses_instead_of_resetting(
    tmp_path, monkeypatch
) -> None:
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=10.0, burst=3)
    lim.record_throttled("600")
    real_read_text = Path.read_text

    def unreadable(path: Path, *args, **kwargs):
        if path == lim.state_path:
            raise PermissionError("simulated unreadable limiter state")
        return real_read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", unreadable)
    assert lim.acquire() is Decision.ERROR


def test_an_unusable_state_directory_is_an_error_and_never_raises(tmp_path):
    """A regular file where the state directory should be. Unlike a chmod-based
    fixture, this fails for every uid, root included."""
    blocked = tmp_path / "blocked"
    blocked.write_text("not a directory", encoding="utf-8")
    fake = _Fake()
    lim = CrossProcessLimiter(
        blocked,
        LimiterConfig(
            min_interval_s=10.0, burst=1, backoff_base_s=30.0,
            backoff_max_s=600.0, lock_wait_s=2.0,
        ),
        clock=fake.time,
        sleep=fake.sleep,
    )
    assert lim.acquire() is Decision.ERROR
    assert lim.acquire(max_wait_s=60.0) is Decision.ERROR
    # The recorders swallow their own errors, or a broken limiter would raise in
    # the middle of a fail-closed result.
    lim.record_throttled("30")
    lim.record_success(fake.now)


def test_a_symlinked_state_directory_is_an_error_and_writes_nothing(tmp_path):
    """The state directory must be a real directory that this uid owns:
    `mkdir(exist_ok=True)` accepts whatever is there, and the fallback lives under
    a world-writable temp dir. `lstat` sees the symlink rather than following it,
    and the refusal is `ERROR`, the fail-closed `limiter-error`.
    """
    real = tmp_path / "real-state"
    real.mkdir(mode=0o700)
    link = tmp_path / "linked-state"
    link.symlink_to(real, target_is_directory=True)

    fake = _Fake()
    lim = CrossProcessLimiter(
        link,
        LimiterConfig(
            min_interval_s=0.0, burst=1, backoff_base_s=30.0,
            backoff_max_s=600.0, lock_wait_s=2.0,
        ),
        clock=fake.time,
        sleep=fake.sleep,
    )
    assert lim.acquire() is Decision.ERROR
    assert list(real.iterdir()) == [], "nothing was written through the link"
    # And the recorders stay total, as on every other broken-limiter path.
    lim.record_throttled("30")
    lim.record_success(fake.now)
    assert list(real.iterdir()) == []


def test_a_lock_held_past_the_wait_budget_is_an_error(tmp_path):
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=10.0, burst=1, lock_wait_s=2.0)
    assert lim.acquire() is Decision.ALLOWED  # creates the dir and both files

    # A SEPARATE open file description, so flock genuinely conflicts even
    # though this is the same process.
    holder = os.open(str(lim.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        fake.sleeps.clear()
        assert lim.acquire() is Decision.ERROR
        assert set(fake.sleeps) == {0.05}, "50 ms retry interval"
        assert abs(sum(fake.sleeps) - 2.0) < 0.1, "bounded by lock_wait_s"
    finally:
        fcntl.flock(holder, fcntl.LOCK_UN)
        os.close(holder)

    # Lock free again: back to an ordinary refusal, not an error.
    assert lim.acquire() is Decision.THROTTLED


def test_a_zero_lock_wait_budget_is_an_error_when_the_lock_is_held(tmp_path):
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=0.0, burst=1, lock_wait_s=0.0)
    assert lim.acquire() is Decision.ALLOWED
    holder = os.open(str(lim.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        assert lim.acquire() is Decision.ERROR
        assert fake.sleeps == []
    finally:
        fcntl.flock(holder, fcntl.LOCK_UN)
        os.close(holder)


def test_the_state_file_is_written_atomically(tmp_path, monkeypatch):
    """`.tmp` + `os.replace`, so no reader sees a half-written bucket.

    "No leftover `.tmp`" alone would pass a plain `write_text`, so the replace
    itself is observed: its source is the `.tmp` sibling and its target the state
    file.
    """
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=10.0, burst=2)

    seen: list[tuple[Path, Path]] = []
    real_replace = os.replace

    def recording_replace(src, dst, *args, **kwargs):
        seen.append((Path(src), Path(dst)))
        return real_replace(src, dst, *args, **kwargs)

    monkeypatch.setattr(throttle.os, "replace", recording_replace)
    assert lim.acquire() is Decision.ALLOWED

    assert seen, "the state was written without going through os.replace"
    src, dst = seen[-1]
    assert dst == lim.state_path
    assert src == lim.state_path.parent / (lim.state_path.name + ".tmp")
    assert lim.state_path.exists()
    leftovers = list(lim.state_path.parent.glob("*.tmp"))
    assert leftovers == [], f"temp file not replaced: {leftovers}"


def test_a_failed_write_leaves_the_previous_state_intact(tmp_path, monkeypatch):
    """A write that dies costs the update, never the state already on disk.

    Writing in place truncates first, so the next reader gets a fresh state: a
    full bucket and a closed breaker.
    """
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=10.0, burst=2)
    assert lim.acquire() is Decision.ALLOWED
    before = lim.state_path.read_bytes()

    def failing_replace(src, dst, *args, **kwargs):
        raise OSError("no space left on device")

    monkeypatch.setattr(throttle.os, "replace", failing_replace)

    # Fail-closed rather than raising, and the recorders swallow their own.
    assert lim.acquire() is Decision.ERROR
    lim.record_throttled("30")
    lim.record_success(fake.now)

    assert lim.state_path.read_bytes() == before, (
        "a failed write must not damage the state that was already there"
    )


# Run in each child, through `from_env()`, the construction path production
# uses.
_CHILD = """
import sys
from injection_scanner.throttle import CrossProcessLimiter, Decision

lim = CrossProcessLimiter.from_env("lakera")
allowed = sum(1 for _ in range(20) if lim.acquire() is Decision.ALLOWED)
sys.stdout.write(str(allowed))
"""


def test_the_budget_is_shared_across_processes(tmp_path):
    """Three interpreters, sixty attempts, one bucket of two: the bound
    `burst + elapsed / min_interval_s` does not depend on the number of processes,
    and a per-process limiter would let six calls through.
    """
    env = dict(os.environ)
    env["INJECTION_SCANNER_CACHE_DIR"] = str(tmp_path / "shared")
    env["INJECTION_SCANNER_LAKERA_MIN_INTERVAL_S"] = "3600"  # no refill in-test
    env["INJECTION_SCANNER_LAKERA_BURST"] = "2"
    env["INJECTION_SCANNER_LAKERA_BACKOFF_MAX_S"] = "600"
    env["INJECTION_SCANNER_LAKERA_LOCK_WAIT_S"] = "30"       # real contention
    env["INJECTION_SCANNER_LAKERA_MAX_WAIT_S"] = "0"
    # Importable regardless of how the venv installed the package.
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])

    procs = [
        subprocess.Popen(
            [sys.executable, "-c", _CHILD],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(3)
    ]
    results = []
    try:
        for p in procs:
            out, err = p.communicate(timeout=60)
            assert p.returncode == 0, f"child failed: {err}"
            results.append(int(out.strip()))
    finally:
        # A child wedged on the flock must not keep holding the lock, or every later
        # test in this file times out and the failure is blamed on the next one.
        for p in procs:
            if p.poll() is None:
                p.kill()
                p.wait()

    assert sum(results) == 2, f"per-child allowances: {results}"


class _CappedFake(_Fake):
    """A `_Fake` whose `sleep` refuses to be called more than `cap` times, so an
    unbounded poll loop fails here instead of as a suite timeout elsewhere."""

    cap: int = 50

    def sleep(self, seconds: float) -> None:
        if len(self.sleeps) >= self.cap:
            raise AssertionError(
                f"file_lock polled {self.cap} times without reaching its "
                "deadline — the wait budget never bounded the loop"
            )
        super().sleep(seconds)


@pytest.mark.parametrize(
    "wait_s",
    [
        pytest.param(float("nan"), id="nan"),
        pytest.param(float("inf"), id="inf"),
        pytest.param(float("-inf"), id="negative-inf"),
        pytest.param(-5.0, id="negative"),
        pytest.param("soon", id="non-numeric-string"),
        pytest.param(None, id="none"),
    ],
)
def test_an_unusable_lock_wait_budget_makes_one_attempt_and_gives_up(
    tmp_path, wait_s
):
    """Same coercion as `acquire`: an unusable value is 0.0, one non-blocking
    attempt, then `TimeoutError`. A numeric string is a legitimate budget in both
    places (`float("2")` is 2.0), so it is not in the set.
    """
    lock_path = tmp_path / "cache" / "x.lock"
    lock_path.parent.mkdir(parents=True, mode=0o700)
    holder = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    fake = _CappedFake()
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        with pytest.raises(TimeoutError):
            with throttle.file_lock(
                lock_path, wait_s, clock=fake.time, sleep=fake.sleep
            ):
                raise AssertionError("the lock was held; this must not be reached")
        assert fake.sleeps == [], "a zeroed budget must not poll at all"
    finally:
        fcntl.flock(holder, fcntl.LOCK_UN)
        os.close(holder)


def test_a_sane_lock_wait_budget_still_waits_for_it(tmp_path):
    """The control: sanitising the unusable values changes nothing for a real
    budget, which still polls at 50 ms until it is spent."""
    lock_path = tmp_path / "cache" / "x.lock"
    lock_path.parent.mkdir(parents=True, mode=0o700)
    holder = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    fake = _CappedFake()
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        with pytest.raises(TimeoutError):
            with throttle.file_lock(
                lock_path, 1.0, clock=fake.time, sleep=fake.sleep
            ):
                pass
        assert set(fake.sleeps) == {0.05}
        assert abs(sum(fake.sleeps) - 1.0) < 0.1
    finally:
        fcntl.flock(holder, fcntl.LOCK_UN)
        os.close(holder)


def test_an_uncontended_lock_is_taken_whatever_the_budget_says(tmp_path):
    """A zeroed budget is one ATTEMPT, not a refusal: the uncontended case —
    which is every case in production — still succeeds on the first pass."""
    lock_path = tmp_path / "cache" / "x.lock"
    fake = _CappedFake()
    entered = False
    with throttle.file_lock(
        lock_path, float("nan"), clock=fake.time, sleep=fake.sleep
    ):
        entered = True
    assert entered
    assert fake.sleeps == []


@pytest.mark.parametrize("member", list(Decision))
def test_a_decision_cannot_be_used_as_a_boolean(member):
    with pytest.raises(TypeError):
        bool(member)


def test_the_footgun_spelling_raises_instead_of_failing_open(tmp_path):
    """`if acquire():` on a refusal. Truthy, it would read as permission to call
    the vendor."""
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=3600.0, burst=1)
    assert lim.acquire() is Decision.ALLOWED
    decision = lim.acquire()
    assert decision is Decision.THROTTLED
    with pytest.raises(TypeError):
        if decision:  # noqa: SIM103 — the whole point of the test
            pass


def test_explicit_comparison_is_unaffected():
    """The control: identity, equality and membership all still work, so the
    guard costs nothing at a call site that was written correctly."""
    assert Decision.ALLOWED is Decision.ALLOWED
    assert Decision.ALLOWED != Decision.THROTTLED
    assert Decision("throttled") is Decision.THROTTLED
    assert len([d for d in Decision if d is not Decision.ALLOWED]) == 3


_CANARY = "canary bytes that must survive\n"


def test_a_symlinked_lock_file_is_an_error(tmp_path):
    """The lock is opened by a fixed name; a link there would put the fleet's
    flock on someone else's inode."""
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=0.0)
    canary = tmp_path / "canary.txt"
    canary.write_text(_CANARY, encoding="utf-8")
    lim.lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    lim.lock_path.symlink_to(canary)

    assert lim.acquire() is Decision.ERROR
    assert canary.read_text(encoding="utf-8") == _CANARY
    assert lim.lock_path.is_symlink(), "the link was neither followed nor replaced"


def test_a_symlinked_tmp_file_is_an_error_and_truncates_nothing(tmp_path):
    """`O_TRUNC` through a planted link is the file-clobber primitive."""
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=0.0)
    canary = tmp_path / "canary.txt"
    canary.write_text(_CANARY, encoding="utf-8")
    tmp_link = lim.state_path.parent / (lim.state_path.name + ".tmp")
    tmp_link.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp_link.symlink_to(canary)

    assert lim.acquire() is Decision.ERROR
    assert canary.read_text(encoding="utf-8") == _CANARY
    # And the recorders stay total on this path like every other broken one.
    lim.record_throttled("30")
    lim.record_success(fake.now)
    assert canary.read_text(encoding="utf-8") == _CANARY


@pytest.mark.parametrize("mode", [0o777, 0o770, 0o707])
def test_a_group_or_world_writable_state_directory_is_an_error(tmp_path, mode):
    """Ownership alone is not enough: a mode anyone can write lets another user
    plant those links."""
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=0.0)
    assert lim.acquire() is Decision.ALLOWED, "0700 is the ordinary case"

    os.chmod(state, mode)
    try:
        assert lim.acquire() is Decision.ERROR
    finally:
        os.chmod(state, 0o700)
    assert lim.acquire() is Decision.ALLOWED, "and it recovers when narrowed"


def test_a_sticky_world_writable_directory_is_still_usable(tmp_path):
    """The control: `/tmp` itself is 0o1777, and only an entry's owner can
    unlink or rename it there. Refusing sticky would break the documented
    tempdir fallback for no gain."""
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    fake = _Fake()
    lim = _limiter(tmp_path, fake, min_interval_s=0.0)
    assert lim.acquire() is Decision.ALLOWED

    os.chmod(state, 0o1777)
    try:
        assert lim.acquire() is Decision.ALLOWED
    finally:
        os.chmod(state, 0o700)
