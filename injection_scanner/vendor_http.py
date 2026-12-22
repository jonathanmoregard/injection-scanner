"""Hardened HTTP transport shared by the hosted L2 classifier adapters.

An adapter owns its credential, pinned endpoint, payload and response parse.
The rest lives here once: no redirects and no ambient proxy (`_OPENER`), so a
credential-bearing request reaches only the pinned endpoint; a capped read and
an exact HTTP 200 contract (`_post`); JSON that rejects duplicate keys at every
depth; reasons from the exception type name and a bounded status only
(`transport_reason`); and fleet-wide pacing per vendor (`paced_post`).

No reason built here carries any fragment of the request, the response, a
header or an exception message; server text is discarded, or parsed to a
clamped number by the limiter. `_post` is the one network seam, monkeypatched
in tests.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

from injection_scanner.http_status import bounded_status, status_suffix
from injection_scanner.throttle import (
    BreakerCause,
    CrossProcessLimiter,
    Decision,
    default_max_wait_s,
    env_float,
    env_int,
    vendor_env,
)

# Clamped because both ends fail silently: `inf` or `1e9` would hang a scan
# instead of failing it closed, and a negative value makes every scan read as a
# vendor outage.
ENV_TIMEOUT = "TIMEOUT"
DEFAULT_TIMEOUT_S = 10.0
TIMEOUT_RANGE = (1.0, 120.0)

# The timeout bounds how long a call takes; this bounds how much it returns, so
# a hostile server cannot drive the process to the OOM killer. The ceiling
# keeps a typo from meaning unbounded.
ENV_MAX_RESPONSE_BYTES = "MAX_RESPONSE_BYTES"
DEFAULT_MAX_RESPONSE_BYTES = 1_048_576
MAX_RESPONSE_BYTES_RANGE = (4096, 67_108_864)


@dataclass(frozen=True)
class VendorResult:
    """One vendor's answer for one text.

    `reason` is closed vocabulary: `pass`, `<vendor>:prompt_attack`, or
    `<vendor>_unavailable:<condition>`. `ok` is True only for `pass`;
    `flagged` is True only for `prompt_attack`.
    """

    ok: bool
    reason: str
    flagged: bool = False


@dataclass(frozen=True)
class Reply:
    """What `paced_post` produced: decoded JSON, or a fail-closed result.

    Exactly one is set. `data` is untrusted and must go through the
    adapter's strict response parse; `failure` is ready to return.
    """

    data: object = None
    failure: VendorResult | None = None


class ResponseTooLarge(Exception):
    """The response body exceeded the vendor's `MAX_RESPONSE_BYTES`.

    Its own type so the outage reads `<vendor>_unavailable:ResponseTooLarge`.
    Carries no message: nothing about the refused body, its length included,
    crosses the scanner boundary.
    """


class DuplicateJSONKey(Exception):
    """A JSON object repeated a key. Carries no message (keys are
    server-controlled); `paced_post` maps it to `bad-response`."""


class UnexpectedHTTPStatus(Exception):
    """The status was not exactly HTTP 200. Carries no message so provider
    response metadata cannot reach the reason."""


def timeout_s(vendor: str) -> float:
    return env_float(
        vendor_env(vendor, ENV_TIMEOUT), DEFAULT_TIMEOUT_S, TIMEOUT_RANGE
    )


def max_response_bytes(vendor: str) -> int:
    return env_int(
        vendor_env(vendor, ENV_MAX_RESPONSE_BYTES),
        DEFAULT_MAX_RESPONSE_BYTES,
        MAX_RESPONSE_BYTES_RANGE,
    )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect.

    Returning `None` makes `http_error_3xx` fall through to
    `HTTPDefaultErrorHandler`, which raises `HTTPError` with the original
    status: a 3xx arrives at `transport_reason` exactly like a 500, and no
    second request is issued.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# The default opener follows 3xx and re-sends the credential header to whatever
# host `Location` names. No endpoint here redirects legitimately, so redirects
# are refused rather than validated. `ProxyHandler({})` replaces the ambient
# proxy handler; CPython leaves the empty one out of `.handlers`, but passing it
# still suppresses the default.
def _build_opener():
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirect(),
    )


_OPENER = _build_opener()


def _object_without_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateJSONKey
        result[key] = value
    return result


def strict_json_loads(text: str) -> object:
    """`json.loads`, raising `DuplicateJSONKey` for a repeated key at any
    depth. Untrusted JSON (a response, a credential file) is read through
    this, so a second value cannot shadow the one a check looked at."""
    return json.loads(text, object_pairs_hook=_object_without_duplicate_keys)


def _post(
    url: str, body: bytes, headers: dict, *, timeout: float, max_bytes: int
) -> object:
    """POST `body` and return the decoded JSON.

    Raises on any network / HTTP / decode error and on any status other than
    exact HTTP 200. Goes through `_OPENER` (no redirects, no proxy). The read
    is capped: `read(max_bytes + 1)` detects an oversize body without pulling
    the rest off the socket.
    """
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with _OPENER.open(req, timeout=timeout) as resp:
        try:
            status = resp.status
        except Exception:  # noqa: BLE001 — missing/hostile status fails closed
            raise UnexpectedHTTPStatus from None
        if type(status) is not int or status != 200:
            raise UnexpectedHTTPStatus
        raw = resp.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ResponseTooLarge
    return strict_json_loads(raw.decode("utf-8"))


def send(vendor: str, url: str, body: bytes, headers: dict) -> object:
    """One UNPACED `_post` with `vendor`'s timeout and response cap.

    For an auxiliary request on the vendor's behalf (Model Armor's OAuth
    token exchange) that must take the same hardened path but is not a
    classification and spends no pacing token. Raises like `_post`; the
    caller builds its own closed reason.
    """
    return _post(
        url,
        body,
        headers,
        timeout=timeout_s(vendor),
        max_bytes=max_response_bytes(vendor),
    )


def transport_reason(vendor: str, e: BaseException) -> str:
    """`<vendor>_unavailable:<ExcType>`, plus `:<status>` for an HTTPError.

    Nothing else off the exception: a reason phrase or error body is server text
    that can echo the report. The status is a range-checked integer that tells an
    expired key (401) from throttling (429) from an outage (5xx).
    """
    reason = f"{vendor}_unavailable:{type(e).__name__}"
    if isinstance(e, urllib.error.HTTPError):
        reason += status_suffix(e, "code")
    return reason


def breaker_code(e: BaseException) -> int | None:
    """The HTTP status as a bounded int, for breaker decisions only.

    Unlike `transport_reason`, this decides whether the whole fleet stops calling
    a vendor. Only a real `HTTPError` can trip it; a raising or implausible `.code`
    is `None` and leaves the breaker alone.
    """
    if not isinstance(e, urllib.error.HTTPError):
        return None
    try:
        raw = getattr(e, "code", None)
    except Exception:  # noqa: BLE001 — a raising property is not an outage
        return None
    return bounded_status(raw)


def retry_after(e: BaseException) -> str | None:
    """The raw `Retry-After` header, for the limiter and nothing else.

    Server-supplied TEXT: handed straight to `record_throttled`, which parses
    it to a clamped number and discards the string. Total: a missing or
    raising `headers` yields `None` rather than replacing the vendor's error
    with the failure to read a header.
    """
    try:
        headers = getattr(e, "headers", None)
        if headers is None:
            return None
        value = headers.get("Retry-After")
    except Exception:  # noqa: BLE001 — see the docstring
        return None
    return value if isinstance(value, str) else None


def _trip(limiter: CrossProcessLimiter, e: BaseException) -> None:
    """A 429 opens the breaker with cause QUOTA, a 503 with cause SERVICE —
    the two codes RFC 9110 pairs with `Retry-After`. Anything else leaves it."""
    code = breaker_code(e)
    if code == 429:
        limiter.record_throttled(retry_after(e), cause=BreakerCause.QUOTA)
    elif code == 503:
        limiter.record_throttled(retry_after(e), cause=BreakerCause.SERVICE)


def record_breaker(vendor: str, e: BaseException) -> None:
    """Trip `vendor`'s fleet breaker for an auxiliary request's failure (Model
    Armor's token exchange), exactly as `paced_post` does for its own. Total:
    a limiter that cannot be built records nothing, and the caller still
    fails closed on its own reason."""
    try:
        limiter = CrossProcessLimiter.from_env(vendor)
    except Exception:  # noqa: BLE001 — recording is best-effort by contract
        return
    _trip(limiter, e)


def unavailable(vendor: str, condition: str) -> VendorResult:
    return VendorResult(ok=False, reason=f"{vendor}_unavailable:{condition}")


def paced_post(
    vendor: str,
    url: str,
    body: bytes,
    headers: dict,
    *,
    max_wait_s: float | None,
    before_send: Callable[[], VendorResult | None] | None = None,
) -> Reply:
    """One paced POST for `vendor`. Never raises; fails closed.

    Call only once the request is certain to be sent: a call that cannot happen
    must not spend a token, or one pane's broken config would starve the others.

      1. Limiter construction and `acquire` share one guard. THROTTLED ->
         `throttled`, SERVICE_UNAVAILABLE -> `service-unavailable`, ERROR ->
         `limiter-error`: a broken limiter never waves a call through.
      2. `started_at` is read after `acquire` (which can wait for minutes) and
         before the POST, for `record_success`'s straggler rule.
      3. A decoded 200 records success whatever the verdict.

    The recorders swallow their own errors, so they are called unguarded.
    `max_wait_s=None` means `INJECTION_SCANNER_<VENDOR>_MAX_WAIT_S` (default 0).

    `before_send` runs after admission and before the POST; a `VendorResult` it
    returns is the reply and nothing is sent. It charges per-call allowances
    (Model Armor's budget) and may complete `headers` in place (a bearer token
    that must not expire while the call queues).
    """
    started_at = 0.0
    try:
        limiter = CrossProcessLimiter.from_env(vendor)
        if max_wait_s is None:
            max_wait_s = default_max_wait_s(vendor)
        decision = limiter.acquire(max_wait_s)
        started_at = time.time()
    except Exception:  # noqa: BLE001 — see step 1; fails CLOSED
        decision = Decision.ERROR
    if decision is Decision.THROTTLED:
        return Reply(failure=unavailable(vendor, "throttled"))
    if decision is Decision.SERVICE_UNAVAILABLE:
        return Reply(failure=unavailable(vendor, "service-unavailable"))
    if decision is not Decision.ALLOWED:
        return Reply(failure=unavailable(vendor, "limiter-error"))
    if before_send is not None:
        refusal = before_send()
        if refusal is not None:
            return Reply(failure=refusal)

    try:
        data = send(vendor, url, body, headers)
    except DuplicateJSONKey:
        return Reply(failure=unavailable(vendor, "bad-response"))
    except Exception as e:  # noqa: BLE001 — any failure fails CLOSED
        _trip(limiter, e)
        return Reply(
            failure=VendorResult(ok=False, reason=transport_reason(vendor, e))
        )

    limiter.record_success(started_at)
    return Reply(data=data)
