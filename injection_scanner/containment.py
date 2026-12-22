"""Opaque holders for values that may embed attacker-controlled bytes.

Most of a scanner result is built from a fixed vocabulary. A few fields carry
text from the scanned report, directly or echoed back in a provider error body.
A field typed with a holder from this module may go to the quarantine audit
file and nowhere else.

`repr`, `str` and `json.dumps(..., default=str)` render a redaction, not the
payload. A holder is not a `str`, a Mapping or a dataclass, so concatenation,
iteration and `dataclasses.asdict()` cannot reach the payload either; reading
it means calling `reveal_for_quarantine_record()`, and that awkwardness is
wanted. `QuarantineFieldsCoerced` wraps every assignment to such a field.

Not a hard boundary: `pickle` and `copy.deepcopy` carry the payload in plain
text (blocking `__reduce__` would make `asdict()` raise), and `_value` /
`_values` are ordinary attributes. The holders stop incidental rendering, not
code that goes after the payload.

No imports from the rest of the package, so `honeypot.py` can wrap at the point
where it first touches provider bytes.
"""
from __future__ import annotations

from collections.abc import Mapping


class _OpaqueHolder:
    """Shared redaction and coercion. Subclasses supply `_redaction()`,
    `_BARE_TYPES` and `_adopt_foreign()`."""

    __slots__ = ()

    # Shapes adopted with the payload intact. Anything else goes through
    # `_adopt_foreign`.
    _BARE_TYPES: tuple[type, ...] = ()

    def _redaction(self) -> str:  # pragma: no cover - overridden
        raise NotImplementedError

    @classmethod
    def _adopt_foreign(cls, value: object) -> _OpaqueHolder:  # pragma: no cover - overridden
        raise NotImplementedError

    @staticmethod
    def _render_unexpected(value: object) -> str:
        """`repr(value)`, rendered inside the holder so no bare `str` of attacker
        bytes reaches a caller.

        Never raises: a broken `__repr__` yields its exception's type name, because
        `str(e)` could carry the payload.
        """
        try:
            return repr(value)
        except Exception as e:  # noqa: BLE001 — a broken __repr__ is not an outage
            return f"<unrepresentable: {type(e).__name__}>"

    @classmethod
    def coerce(cls, value: object) -> _OpaqueHolder:
        """Wrap any value; the result is always a holder.

        Wraps rather than raises, because a crash in the consuming server is worse
        than a safe wrap. A holder of this class is returned as is; `None` gives an
        empty holder, not the string "None"; a `_BARE_TYPES` value keeps its payload;
        anything else, including a Mapping whose iteration raises, goes through
        `_adopt_foreign`.
        """
        if isinstance(value, cls):
            return value
        if value is None:
            return cls()  # type: ignore[call-arg]
        if cls._BARE_TYPES and isinstance(value, cls._BARE_TYPES):
            try:
                return cls(value)  # type: ignore[call-arg]
            except Exception:  # noqa: BLE001 — totality outranks fidelity here
                pass
        return cls._adopt_foreign(value)

    def __repr__(self) -> str:
        return self._redaction()

    # Dispatches through `_redaction`, so subclasses are covered too.
    __str__ = __repr__

    __hash__ = None  # type: ignore[assignment]  # mutable / comparable payload


class QuarantineOnlyText(_OpaqueHolder):
    """Opaque holder for one untrusted string: `ScenarioResult.api_error_detail`,
    a provider error body that can echo fragments of the scanned report."""

    __slots__ = ("_value",)

    _BARE_TYPES = (str,)

    def __init__(self, value: str = "") -> None:
        self._value: str = value

    @classmethod
    def _adopt_foreign(cls, value: object) -> QuarantineOnlyText:
        """Wrap a non-string. One expression: no bare local to leak."""
        return cls(cls._render_unexpected(value))

    def reveal_for_quarantine_record(self) -> str:
        """Return the raw string. Its only legal destination is the quarantine audit
        file (`safeio.write_rejection_audit`): it already holds the full report, and the
        consuming agent's file tools are deny-listed from it. Anywhere an LLM can read
        it back is a leak."""
        return self._value

    def _redaction(self) -> str:
        n = len(self._value)
        return f"QuarantineOnlyText(<{n} char{'' if n == 1 else 's'} redacted>)"

    def __bool__(self) -> bool:
        return bool(self._value)

    def __len__(self) -> int:
        return len(self._value)

    def __eq__(self, other: object) -> bool:
        # Same type only: comparing with a bare `str` would make the holder a payload
        # oracle.
        if isinstance(other, QuarantineOnlyText):
            return self._value == other._value
        return NotImplemented

    __hash__ = None  # type: ignore[assignment]


class QuarantineOnly(_OpaqueHolder):
    """Opaque holder for scenario name -> provider API-error detail
    (`HoneypotResult.api_error_details`, `Verdict.honeypot_api_errors`)."""

    __slots__ = ("_values",)

    # `Mapping`, not `dict`: any mapping carries the payload.
    _BARE_TYPES = (Mapping,)

    # Angle brackets keep it from colliding with a scenario name.
    _UNCOERCED_KEY = "<uncoerced>"

    def __init__(self, values: Mapping[str, str] | None = None) -> None:
        # Keys and values become `str`, a `str` verbatim: `default=str` in the audit
        # writer's `json.dumps` covers values only, so a tuple or object key would stop
        # the record being written. Converting one item cannot raise.
        self._values: dict[str, str] = (
            {self._as_text(k): self._as_text(v) for k, v in values.items()}
            if values
            else {}
        )

    @classmethod
    def _as_text(cls, value: object) -> str:
        """A `str` unchanged; anything else rendered inside the holder."""
        return value if isinstance(value, str) else cls._render_unexpected(value)

    @classmethod
    def _adopt_foreign(cls, value: object) -> QuarantineOnly:
        """Wrap a non-mapping. One expression: no bare local to leak."""
        return cls({cls._UNCOERCED_KEY: cls._render_unexpected(value)})

    @classmethod
    def from_texts(cls, texts: Mapping[str, QuarantineOnlyText]) -> QuarantineOnly:
        """Re-key single-value holders into one mapping holder, so the caller never
        unwraps them into bare locals."""
        return cls({k: v.reveal_for_quarantine_record() for k, v in texts.items()})

    def reveal_for_quarantine_record(self) -> dict[str, str]:
        """Return the raw mapping. Its only legal destination is the quarantine audit
        file (`safeio.write_rejection_audit`): it already holds the full report, and the
        consuming agent's file tools are deny-listed from it. Anywhere an LLM can read
        it back is a leak."""
        return dict(self._values)

    def _redaction(self) -> str:
        n = len(self._values)
        return f"QuarantineOnly(<{n} entr{'y' if n == 1 else 'ies'} redacted>)"

    def __bool__(self) -> bool:
        return bool(self._values)

    def __len__(self) -> int:
        return len(self._values)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, QuarantineOnly):
            return self._values == other._values
        return NotImplemented

    __hash__ = None  # type: ignore[assignment]  # mutable payload


class QuarantineFieldsCoerced:
    """Mixin: keep the named fields wrapped, whoever assigns them.

    Subclasses declare `_QUARANTINE_FIELDS = {field_name: holder_class}`,
    un-annotated so `@dataclass` does not take it for a field. `__setattr__`
    coerces every assignment to those names, which covers the generated
    `__init__`, `dataclasses.replace` and later assignment; a `__post_init__` would
    miss the last. `object.__setattr__`, `__dict__` writes and unpickling bypass it.
    """

    _QUARANTINE_FIELDS: dict[str, type[_OpaqueHolder]] = {}

    def __setattr__(self, name: str, value: object) -> None:
        holder = self._QUARANTINE_FIELDS.get(name)
        object.__setattr__(self, name, holder.coerce(value) if holder else value)
