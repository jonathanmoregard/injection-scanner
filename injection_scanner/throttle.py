"""Cross-process rate limiting for the hosted L2 classifiers, plus
`MonthlyBudget`, a monthly allowance for a vendor that bills past its free tier
instead of refusing.

One limiter per vendor (`CrossProcessLimiter.from_env(<vendor>)`): a token
bucket and a circuit breaker in one JSON state file, every operation a
read-modify-write under an exclusive `fcntl.flock`. Many independent processes
share one vendor account; with N of them, at most
`burst + elapsed / min_interval_s` calls reach the vendor in any window of
length `elapsed`, none while the breaker is open, and N is not in the bound.

Wall-clock `time.time()`, because `time.monotonic()` is not comparable across
processes. A clock stepping backwards clamps elapsed at zero, so it can delay
calls but never mint tokens.

A 429 or 503 opens the breaker and a success closes it, unless that call was
issued before the trip: a straggler must not undo the fleet's decision.

Fails closed. `acquire` returns `ALLOWED`, `THROTTLED` (quota breaker or empty
bucket), `SERVICE_UNAVAILABLE` (service breaker) or `ERROR` (limiter
unusable), and the caller rejects on the last three; telling quota from service
outage lets intercept use its degraded quota path for quota only. A limiter
that cannot write its state refuses. A corrupt, truncated or foreign-schema
state file is replaced by a fresh state, so a torn file cannot brick every
scanner.

`Retry-After` is server text: it becomes a clamped number here and is never
stored, logged or put in a reason. There is no on/off switch: "off" is
`min_interval_s=0` plus `backoff_max_s=0`, as in the tests. Every limit is an
input (`LimiterConfig.from_env`); retune through env, not the algorithm.
"""
from __future__ import annotations

import contextlib
import enum
import errno
import fcntl
import json
import math
import os
import re
import stat
import tempfile
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

# Bumped only when the on-disk shape changes. Any other value is foreign and
# discarded like a corrupt file, so another scanner version sharing the
# directory cannot hand this one a bucket it would misread.
_SCHEMA = 2

# ---------- environment variable names ----------

ENV_CACHE_DIR = "INJECTION_SCANNER_CACHE_DIR"

# Per-vendor knobs are `INJECTION_SCANNER_<VENDOR>_<SUFFIX>` (`vendor_env`).
# Each vendor is a separate account, so each has its own inputs and state file.
ENV_MIN_INTERVAL_S = "MIN_INTERVAL_S"
ENV_BURST = "BURST"
ENV_BACKOFF_BASE_S = "BACKOFF_BASE_S"
ENV_BACKOFF_MAX_S = "BACKOFF_MAX_S"
ENV_LOCK_WAIT_S = "LOCK_WAIT_S"
ENV_MAX_WAIT_S = "MAX_WAIT_S"

# A vendor name becomes an env prefix (upper-cased) and a state-file name, so
# it must be a plain lower-case identifier. Anything else would read no
# operator setting at all, silently.
_VENDOR_NAME = re.compile(r"[a-z][a-z0-9_]*\Z")

# ---------- defaults + clamps ----------
#
# Lakera publishes one limit, the Community plan's 10,000 requests a month,
# one every 4.3 minutes. The defaults sit under it: 300 s sustained is 12 calls
# an hour; a burst of 10 lets a multi-pane session restore without refusals;
# and the breaker waits minutes, because recovery takes tens of minutes and a
# short retry only spends the budget on 429s. On a paid tier, loosen through
# env.
#
# Each clamp is a range, so a typo degrades to a sane limiter instead of
# disabling the bucket or parking the fleet.

DEFAULT_MIN_INTERVAL_S = 300.0
DEFAULT_BURST = 10
DEFAULT_BACKOFF_BASE_S = 300.0
DEFAULT_BACKOFF_MAX_S = 3600.0
DEFAULT_LOCK_WAIT_S = 2.0
DEFAULT_MAX_WAIT_S = 0.0

MIN_INTERVAL_RANGE = (0.0, 3600.0)
BURST_RANGE = (1, 1000)
BACKOFF_BASE_RANGE = (0.0, 3600.0)
BACKOFF_MAX_RANGE = (0.0, 86400.0)
LOCK_WAIT_RANGE = (0.0, 60.0)
MAX_WAIT_RANGE = (0.0, 86400.0)

# Fixed: the lock is held for microseconds, and a 1 s poll ceiling lets a waiter
# notice a peer that returned a token or closed the breaker early.
_LOCK_RETRY_SLEEP_S = 0.05
_MAX_POLL_SLEEP_S = 1.0

# A token is a whole call, so anything within this of one is one. Refill
# accumulates per poll, so ten naps of a tenth of the interval reach
# 0.9999999999999999; against a bare `>= 1.0` the remaining wait is below one
# ULP of the wall clock and `acquire` spins until its budget runs out. 1e-9 of
# a token cannot mint a call.
_TOKEN_EPSILON = 1e-9

# `backoff_base_s * 2 ** (failures - 1)` raises OverflowError past ~1024
# consecutive failures. The product is clamped to `backoff_max_s` immediately
# afterwards, so capping the exponent changes no reachable outcome and removes
# the only arithmetic in here that can raise.
_MAX_BACKOFF_DOUBLINGS = 32


def _clamp_float(value: float, bounds: tuple[float, float]) -> float:
    lo, hi = bounds
    return min(max(value, lo), hi)


def env_float(name: str, default: float, bounds: tuple[float, float]) -> float:
    """A float from the environment: malformed -> default, then clamp.

    NaN is refused too: it survives `min`/`max` and would make every comparison in
    `acquire` false. Public, because vendor_http parses its timeouts with it.
    """
    raw = os.environ.get(name)
    value = default
    if raw is not None:
        try:
            value = float(raw)
        except (TypeError, ValueError):
            value = default
    if not math.isfinite(value):
        value = default
    return _clamp_float(value, bounds)


def env_int(name: str, default: int, bounds: tuple[int, int]) -> int:
    """`env_float`'s integer twin. `int()` already refuses `inf`, `nan` and
    `1.5`."""
    raw = os.environ.get(name)
    value = default
    if raw is not None:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            value = default
    lo, hi = bounds
    return min(max(value, lo), hi)


def cache_dir() -> Path:
    """The limiter's state directory.

    `~` is expanded, and a value still not absolute falls back to the default: a
    relative path resolves per process, giving each its own full bucket.

    Never raises, since an escaping exception would abort the scan instead of
    failing it closed. `expanduser()` and `Path.home()` can raise (no `HOME` and
    no passwd entry, as in some containers); the fallback is then a per-uid
    directory under the system temp dir, absolute, and per uid so another user's
    directory cannot collide with it. The name does not make it private:
    `_require_own_directory` checks ownership before every use.
    """
    try:
        raw = os.environ.get(ENV_CACHE_DIR)
        if raw:
            try:
                path = Path(raw).expanduser()
            except (RuntimeError, OSError, ValueError):
                path = Path(raw)
            if path.is_absolute():
                return path
        return Path.home() / ".cache" / "injection-scanner"
    except Exception:  # noqa: BLE001 — TOTAL by contract; see the docstring
        return Path(tempfile.gettempdir()) / f"injection-scanner-{os.getuid()}"


def vendor_env(vendor: str, suffix: str) -> str:
    """`INJECTION_SCANNER_<VENDOR>_<SUFFIX>` for one vendor's knob.

    Raises ValueError for a name that is not a lower-case identifier; every
    caller sits inside a fail-closed guard, and the registry names are fixed.
    """
    if not isinstance(vendor, str) or not _VENDOR_NAME.match(vendor):
        raise ValueError("vendor name must be a lower-case identifier")
    return f"INJECTION_SCANNER_{vendor.upper()}_{suffix}"


def default_max_wait_s(vendor: str) -> float:
    """`acquire`'s wait budget when the caller does not name one.

    Default 0: an interactive scan refuses immediately rather than parking a
    report behind the fleet's budget. Batch callers (`eval`) pass their own.
    """
    return env_float(
        vendor_env(vendor, ENV_MAX_WAIT_S), DEFAULT_MAX_WAIT_S, MAX_WAIT_RANGE
    )


@dataclass(frozen=True)
class LimiterConfig:
    min_interval_s: float
    """Sustained fleet-wide interval: one call per this many seconds. 0
    disables the bucket entirely (the breaker still applies)."""

    burst: int
    """Bucket capacity — how many calls may go out back-to-back after an idle
    period."""

    backoff_base_s: float
    """Breaker delay after the FIRST consecutive throttle that carried no
    usable `Retry-After`. Doubles per consecutive failure."""

    backoff_max_s: float
    """Cap on every breaker delay, `Retry-After` included. Applied on write and
    again on read, so neither a bad header nor a backwards clock step can shut the
    fleet for longer."""

    lock_wait_s: float
    """Bounded wait for the flock before `acquire` gives up with `ERROR`."""

    @classmethod
    def from_env(cls, vendor: str) -> "LimiterConfig":
        """One vendor's limits from `INJECTION_SCANNER_<VENDOR>_*`, starting from the
        shared defaults."""
        def env(suffix: str) -> str:
            return vendor_env(vendor, suffix)

        return cls(
            min_interval_s=env_float(
                env(ENV_MIN_INTERVAL_S), DEFAULT_MIN_INTERVAL_S, MIN_INTERVAL_RANGE
            ),
            burst=env_int(env(ENV_BURST), DEFAULT_BURST, BURST_RANGE),
            backoff_base_s=env_float(
                env(ENV_BACKOFF_BASE_S), DEFAULT_BACKOFF_BASE_S, BACKOFF_BASE_RANGE
            ),
            backoff_max_s=env_float(
                env(ENV_BACKOFF_MAX_S), DEFAULT_BACKOFF_MAX_S, BACKOFF_MAX_RANGE
            ),
            lock_wait_s=env_float(
                env(ENV_LOCK_WAIT_S), DEFAULT_LOCK_WAIT_S, LOCK_WAIT_RANGE
            ),
        )


class Decision(enum.Enum):
    """What `acquire` concluded, a closed vocabulary: `vendor_http.paced_post`
    maps each member to one fixed reason and formats nothing else."""

    ALLOWED = "allowed"
    THROTTLED = "throttled"
    SERVICE_UNAVAILABLE = "service_unavailable"
    ERROR = "error"

    def __bool__(self) -> bool:
        """Refuse truthiness: every member of a plain Enum is truthy, so
        `if limiter.acquire():` would let THROTTLED and ERROR through. Compare members
        explicitly."""
        raise TypeError(
            "compare Decision members explicitly (is Decision.ALLOWED); "
            "truthiness would fail open"
        )


class BreakerCause(enum.Enum):
    """Why the shared breaker is open. Persisted as a closed vocabulary."""

    QUOTA = "quota"
    SERVICE = "service"


@dataclass
class _State:
    """The on-disk bucket + breaker, in memory. Never leaves this module."""

    tokens: float
    updated_at: float
    open_until: float
    failures: int
    breaker_cause: BreakerCause | None

    tripped_at: float
    """When the breaker was last opened or extended; `record_success` ignores a
    success issued before it. 0.0 means never tripped."""


def _parse_retry_after(value: object, now: float) -> float | None:
    """Seconds to wait, from a `Retry-After` header, or None when unusable.

    The header is server text: only this function reads it and only a float
    leaves. Accepts RFC 9110 delta-seconds or an HTTP-date. A negative or
    non-finite number, an unparseable date, trailing junk or any exception gives
    None, and the caller falls back to its own backoff.
    """
    if not isinstance(value, str):
        return None
    try:
        text = value.strip()
        if not text:
            return None
        try:
            seconds = float(text)
        except ValueError:
            seconds = None
        if seconds is not None:
            if not math.isfinite(seconds) or seconds < 0.0:
                return None
            return seconds
        # Raises on anything it cannot read (it does not return None on
        # Python >= 3.10), which the surrounding `except` turns into `None`.
        parsed = parsedate_to_datetime(text)
        if parsed.tzinfo is None:
            # HTTP-dates are GMT; read a zoneless one as UTC, not as the host's zone.
            parsed = parsed.replace(tzinfo=timezone.utc)
        return max(0.0, parsed.timestamp() - now)
    except Exception:  # noqa: BLE001 — TOTAL by contract; see the docstring
        return None


def _require_own_directory(state_dir: Path) -> None:
    """Refuse a state directory this uid does not own, or whose mode grants group
    or world write without the sticky bit.

    `mkdir(mode=0o700, exist_ok=True)` accepts whatever already exists, and the
    temp-dir fallback is world-writable, so another user can get there first.
    `lstat` catches a symlink (which would redirect every state write) and a
    foreign directory; a writable mode would let anyone plant a symlink at the
    fixed lock or tmp name. Any of these hands the fleet's budget to a third
    party, so the answer is to refuse, not repair. Only the final component is
    checked.

    Called from `file_lock`, so it guards the budget ledger too. Callers render
    the raise as their fail-closed default.
    """
    info = os.lstat(state_dir)
    if not stat.S_ISDIR(info.st_mode):
        raise NotADirectoryError("cache state path is not a real directory")
    if info.st_uid != os.getuid():
        raise PermissionError("cache state directory belongs to another user")
    widened = info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    if widened and not (info.st_mode & stat.S_ISVTX):
        raise PermissionError(
            "cache state directory is group- or world-writable without the "
            "sticky bit"
        )


@contextlib.contextmanager
def file_lock(lock_path: Path, wait_s: float, *, clock=time.time, sleep=time.sleep):
    """Exclusive `flock` over `lock_path`, bounded by `wait_s`.

    A fresh fd per call, so the lock also serialises threads (flock belongs to the
    open file description), and the kernel releases it when a holder dies. The
    directory is created 0700 and checked by `_require_own_directory`; the lock
    file opens `O_NOFOLLOW`.

    Limits: the lock is on an inode, so deleting the lock file while it is held
    loses exclusion (wiping the cache directory also resets every bucket and
    monthly budget); and flock is emulated or a no-op on some network and overlay
    filesystems, so the directory belongs on local disk. `LOCK_NB` with retries
    keeps the wait bounded: a wedged peer becomes a `TimeoutError`, not a hung
    scan. Shared by the limiter and the budget ledger.
    """
    lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _require_own_directory(lock_path.parent)
    # A non-numeric, negative or non-finite wait becomes 0.0: one attempt, then
    # TimeoutError. NaN matters most, since `clock() >= deadline` would never be
    # true and a contended lock would poll forever. Checked here because
    # `file_lock` is public.
    try:
        wait_s = float(wait_s)
    except (TypeError, ValueError):
        wait_s = 0.0
    if not math.isfinite(wait_s) or wait_s < 0.0:
        wait_s = 0.0
    deadline = clock() + wait_s
    # The name is fixed and the file is created if absent, so a planted link would
    # put the fleet's flock on an inode of someone else's choosing. ELOOP surfaces
    # as `limiter-error`.
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as e:
                if e.errno not in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                    raise
                if clock() >= deadline:
                    raise TimeoutError("lock wait exceeded") from None
                sleep(_LOCK_RETRY_SLEEP_S)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def atomic_write_json(path: Path, payload: dict) -> None:
    """Write `payload` to `path` via `<path>.tmp` and `os.replace`, inside
    `file_lock`.

    Readers never see a half-written file. No fsync: after a power loss a torn
    file is read as unusable (a fresh limiter state, an ERROR from the budget
    ledger). Created 0o600 regardless of umask, and opened `O_NOFOLLOW` because
    the tmp name is fixed and the open truncates, so a planted link would be a
    write-anything primitive. `os.replace` acts on a link itself and needs no such
    flag.
    """
    tmp = path.parent / (path.name + ".tmp")
    fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(payload))
    os.replace(tmp, path)


class CrossProcessLimiter:
    """A token bucket + circuit breaker shared through one file.

    `state_dir` holds `<name>-throttle.json` and `<name>-throttle.lock`.
    """

    def __init__(
        self,
        state_dir: Path | str,
        config: LimiterConfig,
        *,
        name: str = "lakera",
        clock=time.time,
        sleep=time.sleep,
    ) -> None:
        self._state_dir = Path(state_dir)
        self._config = config
        self._name = name
        self._clock = clock
        self._sleep = sleep
        self._state_path = self._state_dir / f"{name}-throttle.json"
        self._lock_path = self._state_dir / f"{name}-throttle.lock"

    @classmethod
    def from_env(cls, name: str) -> "CrossProcessLimiter":
        """The limiter for vendor `name`: its own env inputs, its own file."""
        return cls(cache_dir(), LimiterConfig.from_env(name), name=name)

    @property
    def state_path(self) -> Path:
        return self._state_path

    @property
    def lock_path(self) -> Path:
        return self._lock_path

    # ---------- public API ----------

    def acquire(self, max_wait_s: float = 0.0) -> Decision:
        """Spend one token, waiting up to `max_wait_s` seconds for one.

        0 returns after one pass. A positive budget blocks until a token is available
        and the breaker is closed, or the deadline passes. The `0.0` default is not
        `INJECTION_SCANNER_<VENDOR>_MAX_WAIT_S`: that applies only where a caller passes
        `default_max_wait_s(vendor)`, so a bare `acquire()` never waits for a token.

        Never raises: every failure of the limiter itself becomes `ERROR`, which the
        caller renders as a fail-closed reject.
        """
        budget = max_wait_s
        try:
            budget = float(budget)
        except (TypeError, ValueError):
            budget = 0.0
        if not math.isfinite(budget) or budget < 0.0:
            budget = 0.0

        try:
            deadline = self._clock() + budget
            while True:
                wait, cause = self._attempt()
                if wait is None:
                    return Decision.ALLOWED
                if self._clock() + wait > deadline:
                    if cause is BreakerCause.SERVICE:
                        return Decision.SERVICE_UNAVAILABLE
                    return Decision.THROTTLED
                # Re-read after a bounded nap rather than sleeping the whole
                # computed gap: another process may return a token or close
                # the breaker while this one waits.
                self._sleep(min(wait, _MAX_POLL_SLEEP_S))
        except Exception:  # noqa: BLE001 — see the docstring
            return Decision.ERROR

    def record_success(self, started_at: float) -> None:
        """Called on a decoded HTTP 200, flagged or not, with the call's issue time.

        Closes the breaker and resets the failure count, unless `started_at` is before
        the last trip: a straggler issued before the fleet's 429s describes a vendor
        that no longer exists. Swallows its own errors; the next `acquire` fails the
        same way and refuses.
        """
        try:
            # An unusable timestamp reads as the epoch, older than any trip, so it is
            # discarded.
            try:
                started_at = float(started_at)
            except (TypeError, ValueError):
                started_at = 0.0
            if not math.isfinite(started_at):
                started_at = 0.0

            with self._locked():
                now = self._clock()
                st = self._load(now)
                if started_at < st.tripped_at:
                    return
                st.failures = 0
                st.open_until = 0.0
                st.tripped_at = 0.0
                st.breaker_cause = None
                self._save(st)
        except Exception:  # noqa: BLE001 — see the docstring
            return

    def record_throttled(
        self,
        retry_after: str | None,
        *,
        cause: BreakerCause = BreakerCause.QUOTA,
    ) -> None:
        """Open the breaker after a quota or service refusal.

        `retry_after` is the raw header and goes no further than `_parse_retry_after`;
        the result is clamped to `backoff_max_s` before it is stored. No token is
        spent or returned: the call was made.
        """
        try:
            # Unknown caller input must never become the quota value that
            # enables the degraded path. Collapse it to the conservative
            # service-outage cause instead.
            if not isinstance(cause, BreakerCause):
                cause = BreakerCause.SERVICE
            with self._locked():
                now = self._clock()
                delay = _parse_retry_after(retry_after, now)
                st = self._load(now)
                service_was_open = (
                    st.breaker_cause is BreakerCause.SERVICE
                    and now < st.open_until
                )
                st.failures += 1
                if delay is None:
                    doublings = min(st.failures - 1, _MAX_BACKOFF_DOUBLINGS)
                    delay = self._config.backoff_base_s * (2.0**doublings)
                if not math.isfinite(delay) or delay < 0.0:
                    delay = 0.0
                delay = min(delay, self._config.backoff_max_s)
                st.open_until = max(st.open_until, now + delay)
                # A later quota response from another in-flight call cannot
                # downgrade a still-open service breaker into the only cause
                # eligible for degraded scanning.
                if cause is BreakerCause.SERVICE or not service_was_open:
                    st.breaker_cause = cause
                # Every throttle refreshes it, so a success must postdate the most recent trip
                # to clear the breaker.
                st.tripped_at = now
                # At most one token survives the outage, so the first call after it is a probe
                # rather than a herd that re-trips the breaker. `_attempt`'s refill rule keeps
                # the shut period from turning into tokens.
                st.tokens = min(st.tokens, 1.0)
                self._save(st)
        except Exception:  # noqa: BLE001 — the next acquire fails the same way
            return

    # ---------- internals ----------

    def _attempt(self) -> tuple[float | None, BreakerCause | None]:
        """One locked pass: the wait and, for an open breaker, its cause.

        A `None` wait means a token was spent; a bucket wait has no cause and counts
        as quota. The refill is saved even when refusing, so `updated_at` stays the
        single reference for refill.
        """
        with self._locked():
            now = self._clock()
            st = self._load(now)
            # Refill counts from the later of the last update and the breaker's close, so
            # an outage never turns into tokens, even when no caller arrived during it.
            # `max(0.0, ...)` keeps a backwards clock step from minting or taking tokens.
            refill_since = max(st.updated_at, st.open_until)
            elapsed = max(0.0, now - refill_since)
            if self._config.min_interval_s <= 0.0:
                st.tokens = float(self._config.burst)
            else:
                st.tokens = min(
                    float(self._config.burst),
                    st.tokens + elapsed / self._config.min_interval_s,
                )
            st.updated_at = now

            if now < st.open_until:
                # Breaker open: no call is made, so no token is spent.
                wait = st.open_until - now
                cause = st.breaker_cause
            elif st.tokens >= 1.0 - _TOKEN_EPSILON:
                # See `_TOKEN_EPSILON`.
                st.tokens = max(0.0, st.tokens - 1.0)
                self._save(st)
                return None, None
            else:
                wait = (1.0 - st.tokens) * self._config.min_interval_s
                cause = None

            self._save(st)
            return wait, cause

    def _locked(self):
        """`file_lock` over this limiter's lock file, with the injected clock and
        sleep. A wedged peer or a foreign directory raises, which `acquire` turns into
        `ERROR`."""
        return file_lock(
            self._lock_path,
            self._config.lock_wait_s,
            clock=self._clock,
            sleep=self._sleep,
        )

    def _fresh(self, now: float) -> _State:
        return _State(
            tokens=float(self._config.burst),
            updated_at=now,
            open_until=0.0,
            failures=0,
            breaker_cause=None,
            tripped_at=0.0,
        )

    def _load(self, now: float) -> _State:
        """Read the state, or a fresh one if the file is missing, torn, the wrong
        shape, a foreign schema or non-finite.

        A real read error propagates, and `acquire` turns it into `ERROR`. The
        finiteness check is explicit because `json.loads` accepts `NaN` and
        `Infinity`.
        """
        try:
            obj = json.loads(self._state_path.read_text(encoding="utf-8"))
            if not isinstance(obj, dict) or obj.get("schema") != _SCHEMA:
                return self._fresh(now)
            tokens = float(obj["tokens"])
            updated_at = float(obj["updated_at"])
            open_until = float(obj["open_until"])
            failures = int(obj["failures"])
            raw_cause = obj["breaker_cause"]
            breaker_cause = (
                None if raw_cause is None else BreakerCause(raw_cause)
            )
            tripped_at = float(obj["tripped_at"])
        except FileNotFoundError:
            return self._fresh(now)
        except (ValueError, TypeError, KeyError):
            return self._fresh(now)
        if not all(
            math.isfinite(v) for v in (tokens, updated_at, open_until, tripped_at)
        ):
            return self._fresh(now)
        return _State(
            tokens=min(max(tokens, 0.0), float(self._config.burst)),
            updated_at=updated_at,
            # Capped on read too: `open_until` is an absolute instant, and after a
            # backwards clock step it could sit far in the future with no call, and so no
            # 200, to clear it. A no-op for every value `record_throttled` writes.
            open_until=min(open_until, now + self._config.backoff_max_s),
            failures=max(failures, 0),
            breaker_cause=breaker_cause,
            # A trip cannot be in the future; after a backwards clock step every success
            # would otherwise read as stale.
            tripped_at=min(tripped_at, now),
        )

    def _save(self, st: _State) -> None:
        """Persist the bucket and breaker, inside the lock.

        The payload names its fields, so a new `_State` field is not written until it
        is added here. A file torn by a power loss loads as `_fresh`, a full bucket:
        fail-open on purpose, so a machine that lost power can scan again, and the
        breaker re-learns within one 429.
        """
        atomic_write_json(
            self._state_path,
            {
                "schema": _SCHEMA,
                "tokens": st.tokens,
                "updated_at": st.updated_at,
                "open_until": st.open_until,
                "failures": st.failures,
                "breaker_cause": (
                    None if st.breaker_cause is None else st.breaker_cause.value
                ),
                "tripped_at": st.tripped_at,
            },
        )


# ---------- monthly spend budget ----------

# Bumped only when the ledger's on-disk shape changes.
_BUDGET_SCHEMA = 1
_MONTH = re.compile(r"[0-9]{4}-[0-9]{2}\Z")


def _utc_month(now: float) -> str:
    return datetime.fromtimestamp(now, UTC).strftime("%Y-%m")


class Reservation:
    """An amount held against one month of a `MonthlyBudget`.

    `decision` is what `reserve` answered. `release()` gives an `ALLOWED`
    amount back to the month it was taken from, for a call the vendor did not
    bill. It is idempotent and never raises; a release that cannot be
    recorded (lock or ledger unusable) keeps the charge, so a failure
    over-counts and never mints budget.
    """

    def __init__(
        self,
        decision: Decision,
        budget: MonthlyBudget | None = None,
        month: str = "",
        amount: int = 0,
    ) -> None:
        self.decision = decision
        self._budget = budget
        self._month = month
        self._amount = amount

    def release(self) -> None:
        budget, self._budget = self._budget, None
        if budget is not None:
            budget._give_back(self._month, self._amount)


class MonthlyBudget:
    """A fleet-wide allowance per UTC calendar month, shared through one file.

    For a vendor that bills past its free tier instead of refusing, so only this
    ledger stops the spend. `reserve(amount)` runs before each request with the
    vendor's size estimate; the caller releases it when the vendor did not bill.
    Same `file_lock` discipline as the limiter, so concurrent reservations cannot
    overspend.

    The ledger is `{"schema", "month": "YYYY-MM", "used"}`. A missing file is an
    empty month, a later month starts at zero, and a clock stepped back into an
    earlier month keeps the count. Unlike the limiter, an unreadable, torn or
    foreign ledger is an ERROR, not a reset, which would re-mint a month of
    billable calls; delete `<name>-budget.json` to start the month over.
    """

    def __init__(
        self,
        state_dir: Path | str,
        name: str,
        limit: int,
        *,
        clock=time.time,
        lock_wait_s: float = DEFAULT_LOCK_WAIT_S,
    ) -> None:
        self._state_dir = Path(state_dir)
        self._name = name
        self._limit = limit
        self._clock = clock
        self._lock_wait_s = lock_wait_s
        self._state_path = self._state_dir / f"{name}-budget.json"
        self._lock_path = self._state_dir / f"{name}-budget.lock"

    @property
    def state_path(self) -> Path:
        return self._state_path

    def reserve(self, amount: int) -> Reservation:
        """Spend `amount` if it fits in this month's remainder. Never raises.

        All-or-nothing, under the ledger lock: `ALLOWED` (spent until
        released), `THROTTLED` (would exceed the limit; nothing spent) or
        `ERROR` (the ledger is unusable, or `amount` is not a non-negative
        integer).
        """
        try:
            if not isinstance(self._name, str) or not _VENDOR_NAME.match(self._name):
                raise ValueError("budget name must be a lower-case identifier")
            if type(amount) is not int or amount < 0:
                raise ValueError("amount must be a non-negative integer")
            with file_lock(self._lock_path, self._lock_wait_s, clock=self._clock):
                month = _utc_month(self._clock())
                stored_month, used = self._load(month)
                if month > stored_month:
                    stored_month, used = month, 0
                if used + amount > self._limit:
                    return Reservation(Decision.THROTTLED)
                self._store(stored_month, used + amount)
                return Reservation(Decision.ALLOWED, self, stored_month, amount)
        except Exception:  # noqa: BLE001 — fails CLOSED; see the docstring
            return Reservation(Decision.ERROR)

    def _give_back(self, month: str, amount: int) -> None:
        """`Reservation.release`: refund `amount` to `month`, if the ledger is
        still on it. A month that has turned started at zero and owes nothing."""
        try:
            with file_lock(self._lock_path, self._lock_wait_s, clock=self._clock):
                stored_month, used = self._load(month)
                if stored_month == month:
                    self._store(month, max(0, used - amount))
        except Exception:  # noqa: BLE001 — keeps the charge; see Reservation
            pass

    def _store(self, month: str, used: int) -> None:
        atomic_write_json(
            self._state_path,
            {"schema": _BUDGET_SCHEMA, "month": month, "used": used},
        )

    def _load(self, month: str) -> tuple[str, int]:
        try:
            raw = self._state_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return month, 0
        obj = json.loads(raw)
        if not isinstance(obj, dict) or obj.get("schema") != _BUDGET_SCHEMA:
            raise ValueError("foreign budget ledger")
        stored_month = obj["month"]
        used = obj["used"]
        if not isinstance(stored_month, str) or not _MONTH.match(stored_month):
            raise ValueError("malformed budget month")
        if type(used) is not int or used < 0:
            raise ValueError("malformed budget count")
        return stored_month, used
