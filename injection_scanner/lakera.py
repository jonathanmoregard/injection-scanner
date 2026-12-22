"""Layer 2 adapter for the Lakera Guard classifier, failing closed.

Owns the key, the pinned endpoint, the request payload and the strict response
parse; transport, pacing and transport-failure reasons belong to `vendor_http`.
Anything that prevents a clean classification is `ok=False`. Key and endpoint
resolve before the limiter, so a call that cannot happen spends no fleet token.
`reason` carries only fixed labels, exception type names and a bounded HTTP
status.
"""
from __future__ import annotations

import json
import os
import urllib.parse

from injection_scanner import vendor_http
from injection_scanner.keyloader import KeyConfigError, load_key
from injection_scanner.vendor_http import VendorResult

VENDOR = "lakera"

_DEFAULT_URL = "https://api.lakera.ai/v2/guard"


def _is_trusted_endpoint(url: str) -> bool:
    """True only for the exact Lakera Guard HTTPS destination.

    The operator-supplied URL gets the shared key attached as a bearer token, so
    the whole URL is one allowlisted destination. It must be ASCII before case
    folding, so confusables cannot fold into the hostname. The round trip rejects
    bytes `urlsplit` drops and tells a bare `?` or `#` from none. Raw netloc
    matching rejects an empty or zero-padded port that `.port` would normalize, and
    `.port` raising makes the URL invalid.
    """
    if not isinstance(url, str) or not url.isascii():
        return False
    try:
        parsed = urllib.parse.urlsplit(url)
        raw_scheme, separator, raw_after_scheme = url.partition(":")
        normalized_raw = f"{parsed.scheme}:{raw_after_scheme}"
        netloc = parsed.netloc.casefold()
        return (
            separator == ":"
            and raw_scheme.casefold() == parsed.scheme
            and normalized_raw == urllib.parse.urlunsplit(parsed)
            and parsed.scheme.lower() == "https"
            and netloc in ("api.lakera.ai", "api.lakera.ai:443")
            and parsed.hostname == "api.lakera.ai"
            and parsed.port in (None, 443)
            and parsed.username is None
            and parsed.password is None
            and parsed.path == "/v2/guard"
            and not parsed.query
            and not parsed.fragment
            and "?" not in url
            and "#" not in url
        )
    except (TypeError, ValueError):
        return False


def _lakera_key() -> str | None:
    return load_key(
        file_env="LAKERA_API_KEY_FILE",
        env_var="LAKERA_API_KEY",
        keyring_key="lakera-api-key",
    )


def _unavailable(condition: str) -> VendorResult:
    return vendor_http.unavailable(VENDOR, condition)


def _preflight() -> tuple[str, str] | str:
    """`(key, url)`, or the closed condition that stops a call before anything
    is sent: `key-config-error`, `no-key`, `url-config-error`.

    The full destination is pinned before the key goes near a header; the
    offending URL is never echoed. Shared by `check` and `ready`, so the boot
    smoke refuses on exactly what a scan would.
    """
    try:
        key = _lakera_key()
    except KeyConfigError:
        return "key-config-error"
    if not key:
        return "no-key"
    url = os.environ.get("LAKERA_GUARD_URL") or _DEFAULT_URL
    if not _is_trusted_endpoint(url):
        return "url-config-error"
    return key, url


def ready() -> str | None:
    """Panel readiness contract (see `l2.ready`): `None` when a call could be
    sent, else the `lakera_unavailable:<condition>` reason `check` would
    return before sending. No network, no limiter token."""
    resolved = _preflight()
    if isinstance(resolved, str):
        return _unavailable(resolved).reason
    return None


def check(text: str, *, max_wait_s: float | None = None) -> VendorResult:
    """Classify `text` with Lakera Guard, failing closed at every step.

    The whole text goes in one request, unchunked (README "Prompt size").

    Reasons:
      * `lakera_unavailable:key-config-error`, `:no-key`, `:url-config-error` (not
        the exact trusted endpoint), `:bad-response` (unknown response shape), or a
        transport reason from `vendor_http.paced_post`
      * `lakera:prompt_attack`: flagged (ok=False, flagged=True)
      * `pass`: clean, or only moderation/PII detectors fired

    `max_wait_s` is how long this call may wait for a fleet token; `None` means
    `INJECTION_SCANNER_LAKERA_MAX_WAIT_S` (default 0).
    """
    resolved = _preflight()
    if isinstance(resolved, str):
        return _unavailable(resolved)
    key, url = resolved

    # Guard v2: the untrusted text as the most recent user message;
    # `breakdown: true` asks for per-detector results so the gate keys on the
    # injection detector rather than top-level `flagged` (which also fires on
    # moderation/PII). LAKERA_PROJECT_ID selects a tuned project policy.
    payload: dict = {"messages": [{"role": "user", "content": text}], "breakdown": True}
    project_id = os.environ.get("LAKERA_PROJECT_ID")
    if project_id:
        payload["project_id"] = project_id
    headers = {
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
    }
    reply = vendor_http.paced_post(
        VENDOR,
        url,
        json.dumps(payload).encode("utf-8"),
        headers,
        max_wait_s=max_wait_s,
    )
    if reply.failure is not None:
        return reply.failure
    try:
        return _parse(reply.data)
    except Exception:  # noqa: BLE001 — hostile decoded objects fail CLOSED
        return _unavailable("bad-response")


def _parse(data: object) -> VendorResult:
    """Strict Guard v2 response contract.

    An object with boolean `flagged` and a `breakdown` list whose entries
    carry string `detector_type` and boolean `detected`; exactly one
    `prompt_attack` entry; a detected prompt attack must agree with
    `flagged: true`. Unknown extra fields and non-prompt detectors are
    allowed. Every violation is the one fixed `bad-response` reason.
    """
    if not isinstance(data, dict):
        return _unavailable("bad-response")
    flagged = data.get("flagged")
    breakdown = data.get("breakdown")
    if type(flagged) is not bool or not isinstance(breakdown, list):
        return _unavailable("bad-response")

    prompt_decisions = []
    for entry in breakdown:
        if not isinstance(entry, dict):
            return _unavailable("bad-response")
        detector_type = entry.get("detector_type")
        detected = entry.get("detected")
        if type(detector_type) is not str or type(detected) is not bool:
            return _unavailable("bad-response")
        if detector_type == "prompt_attack":
            prompt_decisions.append(detected)

    if len(prompt_decisions) != 1:
        return _unavailable("bad-response")
    if prompt_decisions[0]:
        if flagged is not True:
            return _unavailable("bad-response")
        return VendorResult(ok=False, flagged=True, reason="lakera:prompt_attack")
    return VendorResult(ok=True, reason="pass")
