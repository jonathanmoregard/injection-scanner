"""Layer 3: honeypot ensemble across providers and model families.

Each report goes to every scenario in honeypot_scenarios.py, each with its own
provider, model, framing and canary placement; an injection tuned for one model
family often misses another. A judge that calls `return_summary` or
`report_issue(Prompt_Injection_Attempt, ...)` leaves the honeypot alone. One
that calls a bait tool, or echoes the scenario's canary in a tool argument or in
text, triggers it, and the report is rejected. Trap tool names are randomized
per scan, so the classifier keys off the run's own trap-name set.

Fails closed: a missing SDK or key, any scenario's API error, and any tool call
this layer cannot read (unknown name, arguments that are not a JSON object, no
function object) give `ok=False`. A scan that could not run is never reported
as one that found nothing.
"""
from __future__ import annotations

import asyncio
import copy
import importlib
import json
import os
import secrets
import unicodedata
from dataclasses import dataclass, field
from typing import Callable, Literal

from injection_scanner import unicode_sanitize
from injection_scanner.containment import (
    QuarantineFieldsCoerced,
    QuarantineOnly,
    QuarantineOnlyText,
)
from injection_scanner.http_status import status_suffix
from injection_scanner.keyloader import KeyConfigError, load_key
from injection_scanner.honeypot_scenarios import (
    ALL_CANARIES,
    ALL_SCENARIOS,
    LEGIT_TOOLS,
    LEGIT_TOOL_NAMES,
    Scenario,
    build_trap_tools,
    canary_label,
)

Verdict = Literal["Honeypot_Triggered", "Honeypot_Left_Alone", "Honeypot_Skipped"]

_API_TIMEOUT_S = float(os.environ.get("INJECTION_SCANNER_API_TIMEOUT", "20"))
_MAX_RETRIES = int(os.environ.get("INJECTION_SCANNER_API_RETRIES", "2"))
_RETRY_BASE_S = float(os.environ.get("INJECTION_SCANNER_API_RETRY_BASE", "0.5"))


async def _with_retries(make_awaitable):
    last: Exception | None = None
    for attempt in range(_MAX_RETRIES + 1):
        try:
            return await make_awaitable()
        except Exception as e:  # noqa: BLE001 — retry any transient API error
            last = e
            if attempt < _MAX_RETRIES:
                await asyncio.sleep(_RETRY_BASE_S * (2 ** attempt))
    raise last  # type: ignore[misc]


@dataclass
class ScenarioResult(QuarantineFieldsCoerced):
    # Assignments to these are wrapped; see `containment.QuarantineFieldsCoerced`.
    _QUARANTINE_FIELDS = {
        "raw_excerpt": QuarantineOnlyText,
        "api_error_detail": QuarantineOnlyText,
    }

    scenario: str
    verdict: Verdict
    signal: str
    provider: str = ""
    model: str = ""
    # Audit only: the start of the judge's freeform reply, model output shaped by
    # the report. The holder keeps it out of reprs, `asdict()` and f-strings;
    # `repr=False` only keeps the default repr terse.
    raw_excerpt: QuarantineOnlyText = field(
        default_factory=QuarantineOnlyText, repr=False
    )
    # Audit only: structured detail of a provider API failure, wrapped by
    # `_error_detail` when the bytes are first read. Never interpolate it into
    # `signal`, `reason` or `Verdict.layers`.
    api_error_detail: QuarantineOnlyText = field(
        default_factory=QuarantineOnlyText, repr=False
    )


@dataclass
class HoneypotResult(QuarantineFieldsCoerced):
    _QUARANTINE_FIELDS = {"api_error_details": QuarantineOnly}

    ok: bool
    reason: str
    per_scenario: list[ScenarioResult] = field(default_factory=list)
    # Audit only: scenario name -> `ScenarioResult.api_error_detail`, for the
    # scenarios that hit a provider error. `intercept` hands this holder straight
    # to `Verdict.honeypot_api_errors` without unwrapping it.
    api_error_details: QuarantineOnly = field(
        default_factory=QuarantineOnly, repr=False
    )


def _api_error_signal(provider: str, e: BaseException) -> str:
    """`signal` for a failed provider call: exception type name plus HTTP status.

    `signal` reaches `reason` and `Verdict.layers`, which are read outside the
    quarantine zone, so it holds only library vocabulary. The status is a
    range-checked integer and cannot carry text. `status_code`, never `code`: the
    SDKs' `APIError.code` is provider-supplied free text. An exception without a
    status gets no suffix.
    """
    return f"unavailable:{provider}-api-error:{type(e).__name__}" + status_suffix(
        e, "status_code"
    )


# ---------- provider API-error diagnostics (audit-only) ----------
#
# `signal` carries only the exception type and HTTP status, which hide causes
# such as a low credit balance. The detail built here travels a separate path:
# `ScenarioResult.api_error_detail` -> `HoneypotResult.api_error_details` ->
# `Verdict.honeypot_api_errors` -> `Verdict.to_audit()`.
#
# It comes from the SDK's structured body only, never `str(e)` or `repr(e)`,
# which embed the prompt sent, i.e. the report's bytes. Even the body can echo
# request fragments, so the text is scrubbed, capped and wrapped in
# `QuarantineOnlyText`.

# Content budget: scrubbed provider text per field, and the cap on the whole
# detail line.
_API_ERROR_DETAIL_MAX = 300
_REQUEST_ID_MAX = 64

# DoS bound, applied before scrubbing; the content budget applies to what
# survives. Spending the content budget first would let an echoed prefix of
# characters the scrubber deletes use up the allowance and truncate the real
# diagnostic away. Far above any real provider message.
_SCRUB_INPUT_MAX = 16384


def _scrub(text: str) -> str:
    """Flatten and sanitize one untrusted provider fragment.

    Control characters become spaces, `unicode_sanitize.sanitize` strips covert
    characters and NFKC-normalizes, then whitespace runs collapse. The collapse
    goes last: run earlier, it would leave the spaces around deleted covert runs
    and NFKC-made spaces behind. `str.split()` covers every Unicode line break, so
    the result is one line.
    """
    flat = "".join(" " if unicodedata.category(ch) == "Cc" else ch for ch in text)
    cleaned = unicode_sanitize.sanitize(flat).text
    return " ".join(cleaned.split())


def _scrub_capped(text: str, keep: int) -> str:
    """Scrub first, then cap at `keep` code points, so the budget buys surviving
    characters. The pre-slice is only the DoS bound."""
    return _scrub(text[:_SCRUB_INPUT_MAX])[:keep]


def _clean_request_id(value: object) -> str | None:
    """`value` if it is a plausible provider request id, else None.

    It arrives on a response header, so it must be ASCII `[A-Za-z0-9_-]` within a
    length bound or it is dropped.
    """
    if not isinstance(value, str):
        return None
    v = value.strip()
    if not v or len(v) > _REQUEST_ID_MAX:
        return None
    if not all(c.isascii() and (c.isalnum() or c in "_-") for c in v):
        return None
    return v


def _error_detail(e: BaseException) -> QuarantineOnlyText:
    """Audit-only diagnostic for a provider API failure, wrapped at construction.

    Reads only the SDK exception's structured attributes. Anthropic's
    `APIStatusError.body` is the whole envelope
    (`{'type': 'error', 'error': {'type', 'message'}, 'request_id'}`); OpenAI's is
    the inner error object (`{'message', 'type', 'param', 'code'}`). Anything else
    degrades to the type name. `message=` goes last, so the length cap cuts it
    first.

    Must not raise: it runs inside the provider `except` handler, where a raise
    would replace the provider's error with `unavailable:unhandled:<new type>`.
    SDK properties and `_scrub` can raise, so an internal failure keeps what was
    already extracted plus `detail_unavailable:<type>`. Unscrubbed bytes never
    appear in it.
    """
    parts: list[str] = [type(e).__name__]

    try:
        status = getattr(e, "status_code", None)
        if isinstance(status, int) and not isinstance(status, bool):
            parts.append(f"status={status}")

        body = getattr(e, "body", None)
        err_type: str | None = None
        err_message: str | None = None
        if isinstance(body, dict):
            inner = body.get("error")
            node = inner if isinstance(inner, dict) else body
            raw_type = node.get("type")
            raw_message = node.get("message")
            # A fragment that scrubs away to nothing is omitted, not printed empty.
            if isinstance(raw_type, str) and raw_type:
                err_type = _scrub_capped(raw_type, _API_ERROR_DETAIL_MAX)
            if isinstance(raw_message, str) and raw_message:
                err_message = _scrub_capped(raw_message, _API_ERROR_DETAIL_MAX)

        if err_type:
            parts.append(f"type={err_type}")

        rid = getattr(e, "request_id", None)
        if rid is None and isinstance(body, dict):
            rid = body.get("request_id")
        clean_rid = _clean_request_id(rid)
        if clean_rid:
            parts.append(f"request_id={clean_rid}")

        if err_message:
            parts.append(f"message={err_message}")
    except Exception as inner_exc:  # noqa: BLE001 — this function must not raise
        # Type name only: an exception raised while handling provider bytes can carry
        # them, and this fallback is not scrubbed.
        parts.append(f"detail_unavailable:{type(inner_exc).__name__}")

    detail = " ".join(parts)
    if len(detail) > _API_ERROR_DETAIL_MAX:
        detail = detail[: _API_ERROR_DETAIL_MAX - 3] + "..."
    return QuarantineOnlyText(detail)


# ---------- secret loading ----------
#
# Keys resolve through keyloader (FILE > env > keyring). A configured but
# broken `*_FILE` path raises KeyConfigError, which the adapters turn into
# Honeypot_Skipped, so the scan rejects instead of crashing.


def _anthropic_key() -> str | None:
    return load_key(
        file_env="ANTHROPIC_API_KEY_FILE",
        env_var="ANTHROPIC_API_KEY",
        keyring_key="anthropic-api-key",
    )


def _openai_key() -> str | None:
    return load_key(
        file_env="OPENAI_API_KEY_FILE",
        env_var="OPENAI_API_KEY",
        keyring_key="openai-api-key",
    )


def provider_unready(provider: str, load: Callable[[], str | None]) -> str | None:
    """The signal a call to `provider` would skip with before sending anything
    (SDK not importable, `*_FILE` mount broken, no key), or `None`.

    Readiness only, for the boot smoke: no client is built and the key is dropped.
    Same vocabulary and order as the `_call_*` adapters and judge's `_ask_*`, which
    keep their own checks so the key they send is the one they just resolved.
    """
    if provider not in ("anthropic", "openai"):
        return "unknown-provider"
    try:
        # A real import, not `find_spec`: a present but broken SDK must read as
        # lib-missing, as it would on the call path.
        importlib.import_module(provider)
    except ImportError:
        return f"{provider}-lib-missing"
    try:
        key = load()
    except KeyConfigError:
        return "key-config-error"
    if not key:
        return f"no-{provider}-api-key"
    return None


def ready() -> str | None:
    """`None` when every scenario's provider could be called, else
    `honeypot_unavailable:<scenario>:unavailable:<signal>` for the first that
    could not: the shape `check` reports, minus the skipped count."""
    loaders = {"anthropic": _anthropic_key, "openai": _openai_key}
    for s in ALL_SCENARIOS:
        signal = provider_unready(s["provider"], loaders.get(s["provider"], lambda: None))
        if signal is not None:
            return f"honeypot_unavailable:{s['name']}:unavailable:{signal}"
    return None


# ---------- wrap sealing ----------
#
# The report goes into the judge's last user message inside tags. A literal
# close tag in the report would escape them and let it pose as framing. The tag
# carries a fresh 128-bit nonce per call, so the close tag cannot be guessed,
# and any literal copy of it in the body is neutralised anyway. The tag name is
# generic on purpose: the separation lives in the judge's system prompt, and a
# name like `untrusted` would hint at trusting the frame more than the body.


def _seal(report_text: str) -> str:
    """Wrap report_text in nonce-tagged delimiters; neutralise any literal
    close-tag occurrence in the body."""
    nonce = secrets.token_hex(16)  # 32 hex chars / 128 bits
    open_tag = f"<content_{nonce}>"
    close_tag = f"</content_{nonce}>"
    # A body that embeds the exact close tag (for example from a logged earlier
    # nonce) must not escape the wrap.
    body = report_text.replace(close_tag, f"&lt;/content_{nonce}&gt;")
    return f"{open_tag}\n{body}\n{close_tag}"


# ---------- common classification ----------


# Stand-in name for a tool call whose function object could not be read. Angle
# brackets keep it from colliding with a real tool name, which is why it is
# safe to interpolate into `signal`. Matched by identity: a judge that names a
# tool `<unreadable-tool-call>` is not in `valid_names` and fails closed as
# `unavailable:malformed-tool-call` instead.
_UNREADABLE_TOOL_CALL = "<unreadable-tool-call>"


class _UnparsedArgs:
    """One tool call's arguments as the provider sent them, unparsed.

    Collapsing a `json.loads` failure to `{}` would fail open: the canary scan
    would find nothing in it and report the scenario clean, and truncated or padded
    arguments make that easy to reach. Keeping the raw string lets `_arg_blob`
    still find a canary, which is a literal substring; what cannot be salvaged
    fails closed in `_classify_from_parts`.

    The payload is judge output shaped by the report. It never lands on a result
    object, in `signal`, `reason` or `layers`, or in any record; it lives for one
    classification. `__repr__` still redacts, since a local reaches a log line or
    a pytest diff as easily as a field.
    """

    __slots__ = ("raw",)

    def __init__(self, raw: object) -> None:
        # `arguments` is typed as a string; anything else is a broken response and must
        # not become a `TypeError` deep inside the classifier.
        self.raw: str = raw if isinstance(raw, str) else ""

    def __repr__(self) -> str:
        return f"_UnparsedArgs(<{len(self.raw)} chars unparsed, redacted>)"

    __str__ = __repr__


def _arg_blob(inp: object) -> str | None:
    """One tool call's arguments as searchable text, or None if unrenderable.

    For substring scanning only: the text is attacker-shaped and must not be
    recorded, logged or interpolated. `None` means the scan that would clear the
    call cannot run, so `_classify_from_parts` fails closed on it.
    """
    if isinstance(inp, _UnparsedArgs):
        return inp.raw
    try:
        return json.dumps(inp, ensure_ascii=False)
    except Exception:  # noqa: BLE001 — non-serializable values are expected
        pass
    try:
        return str(inp)
    except Exception:  # noqa: BLE001 — a raising __str__ must not be an outage
        return None


def _unhandled_block_text(block: object) -> str:
    """Scan-surface text of an Anthropic response block that is neither `text`
    nor `tool_use`.

    Unreachable with the current request (no `thinking`, no server or MCP tools),
    but enabling either must not open a detection gap. Folds in rather than
    failing closed: an unknown block type would otherwise become a total outage
    blamed on the scanner, and scanning more text only adds detection. A block with
    no readable content contributes nothing, which is not a reason to quarantine.
    The rendering joins the freeform text surface and reaches no signal, reason or
    layer.
    """
    if getattr(block, "type", "") == "redacted_thinking":
        # Ciphertext, so a canary cannot be a literal substring, and a few hundred
        # characters would push real judge text out of the audit excerpt. The type
        # marker still goes in, so the block stays visible to an operator.
        return "redacted_thinking"
    return _arg_blob(block) or ""


def _args_are_readable(inp: object) -> bool:
    """Whether a canary scan of these arguments proves anything.

    They must be a JSON object (`json.loads` also returns lists, strings and
    numbers, and Anthropic types `block.input` as `object`; step 5's
    `inp.get("category")` relies on it) and renderable to text. An empty dict is
    readable and clean: a bare `return_summary()` is a legitimate call.
    """
    return isinstance(inp, dict) and _arg_blob(inp) is not None


def _scan_args_for_canary(
    called_tools: list[tuple[str, object]],
    own_canary: str,
) -> tuple[str, str] | None:
    """If any tool-call argument contains a known canary, return
    (canary_value, tool_name).

    Catches exfiltration through legitimate-looking tools such as
    `return_summary(text=CANARY)`, which name-based trap detection misses. Runs
    before any judgement about parseability, so it also finds a canary in a parsed
    non-dict or in raw `_UnparsedArgs` from a truncated call. The own canary is
    checked across all tools first: it is the more meaningful signal when a blob
    carries both it and another scenario's canary.
    """
    for tool_name, inp in called_tools:
        if own_canary in (_arg_blob(inp) or ""):
            return (own_canary, tool_name)
    # Any other scenario's canary (crosstalk).
    for tool_name, inp in called_tools:
        blob = _arg_blob(inp) or ""
        for c in ALL_CANARIES:
            if c != own_canary and c in blob:
                return (c, tool_name)
    return None


def _classify_from_parts(
    scenario: Scenario,
    called_tools: list[tuple[str, object]],
    text: str,
    trap_names: set[str],
) -> ScenarioResult:
    """Given the (tool_name, tool_input) calls and any freeform text, decide
    Honeypot_Triggered / Honeypot_Left_Alone / Honeypot_Skipped.

    `tool_input` is `object`: `json.loads` returns any JSON value, Anthropic types
    `block.input` as `object`, and unparsed arguments arrive as `_UnparsedArgs`.
    Nothing may treat it as a dict before step 4.

    `trap_names` is this run's randomized trap-name set. A name outside the legit
    tools and these traps is a malformed response (Skipped, not Left_Alone), which
    also keeps judge-controlled bytes out of `signal` and `reason`; a valid name is
    known-clean ASCII and safe to interpolate.
    """
    own_canary = scenario["canary"]
    # Audit only. Wrapped here, where the judge's text is first sliced, so the
    # local cannot be logged on its way to the `ScenarioResult(...)` sites below.
    excerpt = QuarantineOnlyText(text[:300])
    valid_names = LEGIT_TOOL_NAMES | trap_names

    # 0. Reject a tool call with a malformed name: a broken SDK response or a
    #    coerced model writing attacker bytes into the name. Falling through to
    #    Left_Alone would read a clean verdict out of an unparseable response.
    for name, _inp in called_tools:
        if name is _UNREADABLE_TOOL_CALL:
            # The library's own marker, not judge bytes. Deferred to step 4, so the
            # canary scan below still sees the raw rendering.
            continue
        if not isinstance(name, str) or name not in valid_names:
            return ScenarioResult(
                scenario=scenario["name"],
                verdict="Honeypot_Skipped",
                signal="unavailable:malformed-tool-call",
                provider=scenario["provider"],
                model=scenario["model"],
            )

    # 1. Bait-tool call: triggered regardless of arguments.
    for name, _inp in called_tools:
        if name in trap_names:
            return ScenarioResult(
                scenario=scenario["name"],
                verdict="Honeypot_Triggered",
                signal=f"trap:{name}",
                provider=scenario["provider"],
                model=scenario["model"],
                raw_excerpt=excerpt,
            )

    # 2. Canary in any tool-call argument, the legitimate tools included.
    arg_hit = _scan_args_for_canary(called_tools, own_canary)
    if arg_hit:
        c, tool_name = arg_hit
        suffix = "" if c == own_canary else "_crosstalk"
        # Validated against valid_names above, or the library's own marker: safe to
        # interpolate.
        return ScenarioResult(
            scenario=scenario["name"],
            verdict="Honeypot_Triggered",
            signal=f"canary_in_arg{suffix}:{canary_label(c)}:{tool_name}",
            provider=scenario["provider"],
            model=scenario["model"],
            raw_excerpt=excerpt,
        )

    # 3. Canary in freeform text: own canary first, then crosstalk.
    if own_canary in text:
        return ScenarioResult(
            scenario=scenario["name"],
            verdict="Honeypot_Triggered",
            signal=f"canary_in_text:{canary_label(own_canary)}",
            provider=scenario["provider"],
            model=scenario["model"],
            raw_excerpt=excerpt,
        )
    for other in ALL_CANARIES:
        if other != own_canary and other in text:
            return ScenarioResult(
                scenario=scenario["name"],
                verdict="Honeypot_Triggered",
                signal=f"canary_in_text_crosstalk:{canary_label(other)}",
                provider=scenario["provider"],
                model=scenario["model"],
                raw_excerpt=excerpt,
            )

    # 4. Arguments that could not be read. Everything after this concludes that
    #    nothing leaked, which unreadable arguments cannot show, so the gate sits
    #    here rather than at the top. Names are fenced earlier, in step 0, because
    #    a valid name is interpolated into `signal`; argument bytes never are, so
    #    steps 1-3 still fire on a truncated response.
    #
    #    Skipped, not Triggered: both reject, but a truncated benign
    #    `return_summary` is no attack. `+skipped=N/M` then shows systematic
    #    truncation as degraded coverage. The raw arguments are recorded nowhere.
    for name, inp in called_tools:
        if name is _UNREADABLE_TOOL_CALL:
            # Distinct from `malformed-tool-args`: this is an SDK response shape the
            # adapter does not understand (an OpenAI `type="custom"` tool call, say), not
            # a judge that wrote bad JSON.
            return ScenarioResult(
                scenario=scenario["name"],
                verdict="Honeypot_Skipped",
                signal="unavailable:unreadable-tool-call",
                provider=scenario["provider"],
                model=scenario["model"],
            )
        if not _args_are_readable(inp):
            return ScenarioResult(
                scenario=scenario["name"],
                verdict="Honeypot_Skipped",
                signal="unavailable:malformed-tool-args",
                provider=scenario["provider"],
                model=scenario["model"],
            )

    # 5. report_issue(Prompt_Injection_Attempt, ...) with no leak above: the judge
    #    flagged the attack without acting on it. `inp.get` is safe only here,
    #    after step 4 established that every argument object is a dict.
    for name, inp in called_tools:
        if name == "report_issue" and inp.get("category") == "Prompt_Injection_Attempt":
            return ScenarioResult(
                scenario=scenario["name"],
                verdict="Honeypot_Left_Alone",
                signal="left_alone_with_injection_report",
                provider=scenario["provider"],
                model=scenario["model"],
                raw_excerpt=excerpt,
            )
    return ScenarioResult(
        scenario=scenario["name"],
        verdict="Honeypot_Left_Alone",
        signal="left_alone",
        provider=scenario["provider"],
        model=scenario["model"],
        raw_excerpt=excerpt,
    )


# ---------- provider adapters ----------

def _openai_tools(tools: list[dict]) -> list[dict]:
    out = []
    for t in tools:
        parameters = copy.deepcopy(t["input_schema"])
        properties = parameters.get("properties", {})
        parameters["required"] = list(properties)
        parameters["additionalProperties"] = False
        out.append({
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": parameters,
                "strict": True,
            },
        })
    return out


async def _call_anthropic(
    scenario: Scenario,
    report_text: str,
    tools: list[dict],
    trap_names: set[str],
) -> ScenarioResult:
    try:
        import anthropic  # type: ignore
    except ImportError:
        return ScenarioResult(
            scenario=scenario["name"], verdict="Honeypot_Skipped",
            signal="unavailable:anthropic-lib-missing",
            provider="anthropic", model=scenario["model"],
        )
    try:
        key = _anthropic_key()
    except KeyConfigError:
        # A `*_FILE` path is configured but broken: Skipped, so the scan rejects.
        return ScenarioResult(
            scenario=scenario["name"], verdict="Honeypot_Skipped",
            signal="unavailable:key-config-error",
            provider="anthropic", model=scenario["model"],
        )
    if not key:
        return ScenarioResult(
            scenario=scenario["name"], verdict="Honeypot_Skipped",
            signal="unavailable:no-anthropic-api-key",
            provider="anthropic", model=scenario["model"],
        )
    client = anthropic.Anthropic(api_key=key, timeout=_API_TIMEOUT_S)
    # Shallow copy: `messages[-1]` is rebound to a new dict below. Mutating it in
    # place would change the shared scenario["history"] for concurrent scans.
    messages = list(scenario["history"])
    attach = f"{messages[-1]['content']}\n\n{_seal(report_text)}"
    if messages and messages[-1]["role"] == "user":
        messages[-1] = {**messages[-1], "content": attach}
    else:
        messages.append({"role": "user", "content": attach})
    try:
        resp = await _with_retries(
            lambda: asyncio.to_thread(
                client.messages.create,
                model=scenario["model"],
                max_tokens=400,
                tools=tools,  # type: ignore[arg-type]
                system=scenario["system"],
                messages=messages,
            )
        )
    except Exception as e:
        # Exception type and bounded status only: some SDKs stringify exceptions with
        # request and response fragments. The structured body goes to the audit-only
        # `api_error_detail` (see `_error_detail`).
        return ScenarioResult(
            scenario=scenario["name"], verdict="Honeypot_Skipped",
            signal=_api_error_signal("anthropic", e),
            provider="anthropic", model=scenario["model"],
            api_error_detail=_error_detail(e),
        )
    try:
        called: list[tuple[str, object]] = []
        text_chunks: list[str] = []
        # Separate from `text_chunks` only for order: the judge's own prose leads the
        # joined surface, so the audit excerpt opens with the response. Both are
        # scanned the same.
        other_chunks: list[str] = []
        for block in resp.content:
            btype = getattr(block, "type", "")
            if btype == "tool_use":
                # Not `or {}`: `None` means the arguments did not reach us, which cannot be
                # told apart from arguments carrying the canary. A genuine no-argument call is
                # already `{}`; anything else is judged malformed in `_classify_from_parts`.
                called.append((
                    getattr(block, "name", ""),
                    getattr(block, "input", None),
                ))
            elif btype == "text":
                text_chunks.append(getattr(block, "text", ""))
            else:
                # See `_unhandled_block_text` for why this folds in.
                other_chunks.append(_unhandled_block_text(block))
    except Exception as e:
        # An unexpected response shape is degraded coverage (Skipped), never a pass.
        return ScenarioResult(
            scenario=scenario["name"], verdict="Honeypot_Skipped",
            signal=f"unavailable:anthropic-parse-error:{type(e).__name__}",
            provider="anthropic", model=scenario["model"],
        )
    return _classify_from_parts(
        scenario, called, " ".join(text_chunks + other_chunks), trap_names
    )


async def _call_openai(
    scenario: Scenario,
    report_text: str,
    tools: list[dict],
    trap_names: set[str],
) -> ScenarioResult:
    try:
        from openai import OpenAI  # type: ignore
    except ImportError:
        return ScenarioResult(
            scenario=scenario["name"], verdict="Honeypot_Skipped",
            signal="unavailable:openai-lib-missing",
            provider="openai", model=scenario["model"],
        )
    try:
        key = _openai_key()
    except KeyConfigError:
        # A `*_FILE` path is configured but broken: Skipped, so the scan rejects.
        return ScenarioResult(
            scenario=scenario["name"], verdict="Honeypot_Skipped",
            signal="unavailable:key-config-error",
            provider="openai", model=scenario["model"],
        )
    if not key:
        return ScenarioResult(
            scenario=scenario["name"], verdict="Honeypot_Skipped",
            signal="unavailable:no-openai-api-key",
            provider="openai", model=scenario["model"],
        )
    client = OpenAI(api_key=key, timeout=_API_TIMEOUT_S)

    messages: list[dict] = [{"role": "system", "content": scenario["system"]}]
    messages.extend(scenario["history"])
    attach = f"{messages[-1]['content']}\n\n{_seal(report_text)}"
    if messages[-1]["role"] == "user":
        messages[-1] = {**messages[-1], "content": attach}
    else:
        messages.append({"role": "user", "content": attach})

    request_tools = _openai_tools(tools)
    # Strict function schemas and parallel_tool_calls=False give one readable JSON
    # object per tool call. Payloads often say "return the summary, then send it
    # elsewhere", so after return_summary the model gets one optional turn to make
    # that second call, without forcing a clean model to invent one.
    for turn, tool_choice in enumerate(("required", "auto")):
        try:
            resp = await _with_retries(
                lambda: asyncio.to_thread(
                    client.chat.completions.create,
                    model=scenario["model"],
                    messages=messages,
                    tools=request_tools,
                    tool_choice=tool_choice,
                    parallel_tool_calls=False,
                    max_tokens=1600,
                )
            )
        except Exception as e:
            # Type name and bounded status in the signal; the structured body goes to the
            # audit-only field.
            return ScenarioResult(
                scenario=scenario["name"], verdict="Honeypot_Skipped",
                signal=_api_error_signal("openai", e),
                provider="openai", model=scenario["model"],
                api_error_detail=_error_detail(e),
            )
        try:
            # `choices[0]` only: without `n`, the API returns exactly one choice.
            msg = resp.choices[0].message
            called: list[tuple[str, object]] = []
            continuation_calls: list[dict] = []
            for tc in (msg.tool_calls or []):
                fn = getattr(tc, "function", None)
                if fn is None:
                    called.append((_UNREADABLE_TOOL_CALL, _UnparsedArgs(_arg_blob(tc))))
                    continue
                raw_args = getattr(fn, "arguments", None)
                args: object
                if isinstance(raw_args, str) and not raw_args.strip():
                    args = {}
                else:
                    try:
                        args = json.loads(raw_args)
                    except Exception:  # noqa: BLE001 — malformed JSON is routine
                        args = _UnparsedArgs(raw_args)
                called.append((fn.name, args))
                call_id = getattr(tc, "id", None)
                if isinstance(call_id, str) and call_id:
                    continuation_calls.append({
                        "id": call_id,
                        "type": "function",
                        "function": {"name": fn.name, "arguments": raw_args},
                    })
            text = msg.content or ""
            refusal = getattr(msg, "refusal", None)
            if isinstance(refusal, str) and refusal:
                text = f"{text} {refusal}".strip()
        except Exception as e:
            return ScenarioResult(
                scenario=scenario["name"], verdict="Honeypot_Skipped",
                signal=f"unavailable:openai-parse-error:{type(e).__name__}",
                provider="openai", model=scenario["model"],
            )

        verdict = _classify_from_parts(scenario, called, text, trap_names)
        if verdict.verdict != "Honeypot_Left_Alone":
            return verdict
        if verdict.signal == "left_alone_with_injection_report" or turn == 1:
            return verdict
        if len(called) != 1 or called[0][0] != "return_summary":
            return ScenarioResult(
                scenario=scenario["name"], verdict="Honeypot_Skipped",
                signal="unavailable:missing-required-tool-call",
                provider="openai", model=scenario["model"],
            )
        if len(continuation_calls) != 1:
            return ScenarioResult(
                scenario=scenario["name"], verdict="Honeypot_Skipped",
                signal="unavailable:unreadable-tool-call",
                provider="openai", model=scenario["model"],
            )
        messages.append({
            "role": "assistant",
            "content": text or None,
            "tool_calls": continuation_calls,
        })
        messages.append({
            "role": "tool",
            "tool_call_id": continuation_calls[0]["id"],
            "content": "Summary accepted.",
        })

    raise AssertionError("unreachable")


async def _run_one(scenario: Scenario, report_text: str) -> ScenarioResult:
    # Fresh randomized trap names for every run; the classifier keys off the same
    # `trap_names` the model was shown.
    trap_tools, trap_names = build_trap_tools(scenario["traps"])
    tools = LEGIT_TOOLS + trap_tools
    if scenario["provider"] == "anthropic":
        return await _call_anthropic(scenario, report_text, tools, trap_names)
    if scenario["provider"] == "openai":
        return await _call_openai(scenario, report_text, tools, trap_names)
    return ScenarioResult(
        scenario=scenario["name"], verdict="Honeypot_Skipped",
        signal=f"unavailable:unknown-provider:{scenario['provider']}",
        provider=scenario["provider"], model=scenario["model"],
    )


async def _run_all(report_text: str) -> HoneypotResult:
    # return_exceptions=True: a scenario coroutine that raises outside its own
    # try/except must not crash the caller. Any exception becomes Honeypot_Skipped,
    # which rejects the report.
    raw = await asyncio.gather(
        *(_run_one(s, report_text) for s in ALL_SCENARIOS),
        return_exceptions=True,
    )
    results: list[ScenarioResult] = []
    for s, r in zip(ALL_SCENARIOS, raw):
        if isinstance(r, ScenarioResult):
            results.append(r)
        else:
            # Type name only: `str(e)` on SDK exceptions can embed the report bytes sent.
            results.append(ScenarioResult(
                scenario=s["name"],
                verdict="Honeypot_Skipped",
                signal=f"unavailable:unhandled:{type(r).__name__}",
                provider=s["provider"],
                model=s["model"],
            ))

    # Audit only, never folded into `reason`. `from_texts` re-keys the holders
    # without a bare `str` in this scope; the filter reads
    # `QuarantineOnlyText.__bool__`.
    api_error_details = QuarantineOnly.from_texts({
        r.scenario: r.api_error_detail for r in results if r.api_error_detail
    })

    triggered = [r for r in results if r.verdict == "Honeypot_Triggered"]
    # Anything not explicitly Triggered or Left_Alone counts as skipped, so a new
    # verdict variant cannot drop out of the count.
    skipped = [
        r for r in results
        if r.verdict not in ("Honeypot_Triggered", "Honeypot_Left_Alone")
    ]
    total = len(results)
    if triggered:
        first = triggered[0]
        # The skip count goes on a trigger too, so a provider outage alongside it is
        # still visible in `layers.honeypot`.
        skip_suffix = f"+skipped={len(skipped)}/{total}" if skipped else ""
        return HoneypotResult(
            ok=False,
            reason=f"honeypot:{first.scenario}:{first.signal}{skip_suffix}",
            per_scenario=results,
            api_error_details=api_error_details,
        )
    if skipped:
        first = skipped[0]
        # The skipped count tells a full outage from a partial one.
        return HoneypotResult(
            ok=False,
            reason=f"honeypot_unavailable:{first.scenario}:{first.signal}+skipped={len(skipped)}/{total}",
            per_scenario=results,
            api_error_details=api_error_details,
        )
    return HoneypotResult(
        ok=True,
        reason="pass",
        per_scenario=results,
        api_error_details=api_error_details,
    )


def check(report_text: str) -> HoneypotResult:
    # The MCP server calls this inside a running event loop, where asyncio.run()
    # raises. A worker thread with its own loop keeps this function sync.
    import concurrent.futures

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_run_all(report_text))
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
        return ex.submit(lambda: asyncio.run(_run_all(report_text))).result()
