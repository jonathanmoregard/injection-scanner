"""Turn a provider-supplied HTTP status into something safe for `reason`,
`signal` and `Verdict.layers`, which leave the quarantine zone.

Those strings carry exception type names and nothing derived from provider
text. A status is an integer from a small range, so once coerced and
range-checked it cannot carry provider bytes, and it tells an expired key (401)
from throttling (429) from an outage (5xx).

Callers rely on two properties: nothing here raises, since every call site is
inside an `except` handler building a fail-closed result; and the output is a
real `int` or None, never a passthrough. The reason phrase, response body, SDK
error body and text headers do not belong here, because providers can echo
request fragments in them; only the honeypot's audit-only `api_error_detail`
may carry them.
"""
from __future__ import annotations

# A range, not an allowlist: proxies emit codes no RFC defines (nginx 444/499,
# Cloudflare 520-530), and an operator needs to see them. Anything outside the
# range is a rebound attribute or a bug.
_MIN_STATUS = 100
_MAX_STATUS = 599


def bounded_status(value: object) -> int | None:
    """`value` as an `int` in [100, 599], or None. A numeric string is converted,
    so the caller never formats the original object."""
    try:
        # `isinstance(value, bool)` before `int()`: bools are ints, and a
        # status code is never one.
        if isinstance(value, bool):
            return None
        code = int(value)  # type: ignore[call-overload]
        if _MIN_STATUS <= code <= _MAX_STATUS:
            return code
    except Exception:  # noqa: BLE001 — TOTAL by contract; see module docstring
        pass
    return None


def status_suffix(exc: BaseException, attr: str) -> str:
    """`":<code>"` when `exc.<attr>` is a plausible HTTP status, else `""`.

    The caller names `attr`: `HTTPError.code` for urllib,
    `APIStatusError.status_code` for the SDKs. Never the SDKs' `APIError.code`,
    which is provider free text. `getattr`'s default absorbs only
    `AttributeError`, and these SDK properties can raise anything.
    """
    try:
        raw = getattr(exc, attr, None)
    except Exception:  # noqa: BLE001 — a raising property is not an outage
        return ""
    code = bounded_status(raw)
    return "" if code is None else f":{code}"
