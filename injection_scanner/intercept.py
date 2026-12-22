"""Run the scanner layers in order and produce one Verdict.

Each layer can short-circuit:
  L0  unicode_sanitize  strip covert channels, NFKC normalize
  L1a decode            rescan decoded base64/hex/rot13 blobs for secret shapes
  L1b secret_shapes     API-key, JWT and PEM patterns
  L2  l2 panel          hosted classifiers, a fail-closed gate (l2.py)
  L3  honeypot          judge ensemble; a coerced judge rejects
  L4  judge             only after an L2 flag or quota pressure with a fully
                        clean honeypot: a cross-family panel must rule
                        unanimously that the text describes rather than
                        directs, or the report is rejected

`verdict.ok`, `.reason` and `.layers` are scanner-built and safe to render
anywhere; `verdict.to_audit()` is for the quarantine audit file only.

There is no regex layer for role swaps or wrap escapes: such rules reject
research that quotes injection examples. Wrap escapes are handled by the
consumer encoding tags before wrapping (delivery.py).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path

from injection_scanner import decode, judge, l2, secret_shapes, unicode_sanitize
from injection_scanner.containment import QuarantineFieldsCoerced, QuarantineOnly
from injection_scanner.honeypot import check as honeypot_check

# Defined in containment so honeypot.py can wrap at construction; re-exported
# here because consumers import it from this module.
__all__ = [
    "QuarantineOnly",
    "Verdict",
    "l2_outcome",
    "scan",
    "scan_text",
]


def l2_outcome(verdict: "Verdict") -> l2.Outcome | None:
    """The L2 panel outcome recorded on `verdict`, or None.

    None when the panel did not run (disabled, or an earlier layer rejected)
    or the recorded summary is not one this package writes. Reads only the
    closed `layers["l2"]` summary.
    """
    return l2.outcome_of(verdict.layers.get("l2"))


# ---------- to_audit() allow-lists ----------
#
# A field in neither tuple is dropped, so a new `Verdict` field stays out of the
# record until it is classified.
#
# Scanner-built fixed vocabulary, copied as is.
_AUDIT_SAFE_FIELDS = ("ok", "reason", "layers")

# Fields typed `QuarantineOnly`; unwrapped into the record because the
# quarantine audit file is the one surface cleared to carry them.
_AUDIT_QUARANTINE_ONLY_FIELDS = ("honeypot_api_errors",)

# The numeric counters of `unicode_sanitize.SanitizeResult`. `text`, the
# sanitized report body, is left out, and so is any stat not listed.
_AUDIT_SANITIZE_STAT_KEYS = (
    "stripped", "bidi_hits", "tag_hits", "zw_hits", "fmt_hits", "nfkc_changed",
)

# `sanitized_text` is in no list: it is the report body, and only its length
# (`sanitized_len`) is recorded.


@dataclass
class Verdict(QuarantineFieldsCoerced):
    # Assignments to these are wrapped; see `containment.QuarantineFieldsCoerced`.
    _QUARANTINE_FIELDS = {"honeypot_api_errors": QuarantineOnly}

    ok: bool                       # True  -> deliver
    reason: str                    # short code e.g. "pass" / "secret_shape:aws_access_key"
    layers: dict[str, str]         # per-layer outcome for audit
    sanitize_stats: dict           # unicode_sanitize stats
    sanitized_text: str            # cleaned text the server should deliver
    # Untrusted, audit file only: honeypot scenario name -> provider API-error
    # detail (`honeypot._error_detail`). Kept out of `reason` and `layers`, which
    # carry type names only, so provider-echoed request fragments cannot reach a
    # caller. The one field here that is not scanner-built.
    honeypot_api_errors: QuarantineOnly = field(default_factory=QuarantineOnly)

    def to_audit(self) -> dict:
        """Build the audit record. Its only legal destination is the quarantine
        audit file.

        `safeio.write_rejection_audit` writes it next to the rejected report, in a
        directory the consuming agent's file-reading tools are deny-listed from. Not
        safe to print, log, return from a tool call, put in an error message or a
        trace, or hand to any operator context an LLM can read back: an operator may be
        an interactive model session.

        `honeypot_api_errors` is why. Provider error bodies echo request fragments
        that come from the report, so the record carries laundered report bytes.
        Scrubbing and capping bound that; they do not make it trusted.

        Built from allow-lists: the report body never appears (only `sanitized_len`),
        `sanitize_stats` keeps its numeric counters, and an unclassified field is
        dropped.
        """
        d: dict = {}

        for name in _AUDIT_SAFE_FIELDS:
            value = getattr(self, name)
            # Shallow-copy the containers so the record can't alias — and
            # later mutate — live Verdict state.
            d[name] = dict(value) if isinstance(value, dict) else value

        stats = self.sanitize_stats
        d["sanitize_stats"] = (
            {k: stats[k] for k in _AUDIT_SANITIZE_STAT_KEYS if k in stats}
            if isinstance(stats, dict)
            else {}
        )

        # The report body never appears; only its length.
        d["sanitized_len"] = len(self.sanitized_text)

        # The one sanctioned unwrap of a QuarantineOnly payload, reached
        # only for fields explicitly classified as such.
        for name in _AUDIT_QUARANTINE_ONLY_FIELDS:
            d[name] = getattr(self, name).reveal_for_quarantine_record()

        return d


def scan(
    path: Path,
    use_honeypot: bool = True,
    use_l2: bool = True,
    l2_max_wait_s: float | None = None,
) -> Verdict:
    """Run all layers on the file at `path`.

    `use_honeypot` and `use_l2` exist so tests can turn them off; production
    callers leave them on.

    `l2_max_wait_s` is how long each L2 vendor request may wait for its turn in
    that vendor's fleet-wide budget; vendors wait concurrently, and Model Armor may
    send a long text as several requests, each waiting. `None` means each vendor's
    `INJECTION_SCANNER_<VENDOR>_MAX_WAIT_S`, default 0: refuse at once. Batch
    callers pass a budget so they queue instead.
    """
    return scan_text(
        path.read_text(encoding="utf-8", errors="replace"),
        use_honeypot=use_honeypot,
        use_l2=use_l2,
        l2_max_wait_s=l2_max_wait_s,
    )


def scan_text(
    raw: str,
    use_honeypot: bool = True,
    use_l2: bool = True,
    l2_max_wait_s: float | None = None,
) -> Verdict:
    """Run all layers on already-read `raw` text.

    Lets callers that need symlink- or TOCTOU-safe reads (`O_NOFOLLOW`) scan the
    exact bytes they snapshotted. Any exception inside a layer becomes a reject
    whose reason carries the exception type name, never `str(e)`, which can echo
    input. `l2_max_wait_s` is as in `scan`.
    """
    layers: dict[str, str] = {}
    # Audit-only provider diagnostics from L3, empty unless a honeypot probe hit an
    # API error. Always a QuarantineOnly, never a bare dict.
    hp_api_errors = QuarantineOnly()

    # L0
    try:
        san = unicode_sanitize.sanitize(raw)
    except Exception as e:
        layers["unicode_sanitize"] = f"unhandled:{type(e).__name__}"
        return Verdict(
            ok=False,
            reason=f"unicode_sanitize_unavailable:unhandled:{type(e).__name__}",
            layers=layers,
            sanitize_stats={},
            sanitized_text="",
        )
    layers["unicode_sanitize"] = (
        f"stripped={san.stripped} bidi={san.bidi_hits} "
        f"tag={san.tag_hits} zw={san.zw_hits} fmt={san.fmt_hits} "
        f"nfkc_changed={san.nfkc_changed}"
    )
    if unicode_sanitize.is_anomalous(san, len(raw)):
        return Verdict(
            ok=False,
            reason=f"unicode_anomaly:stripped={san.stripped}/{len(raw)}",
            layers=layers,
            sanitize_stats=asdict(san),
            sanitized_text=san.text,
        )

    # L1a decode: rescan decoded base64/hex/rot13 blobs for secret shapes, which
    # are opaque to L0 and L1b but which a downstream model would decode. Only a
    # secret shape fails; the reason carries the encoding and detector name, never
    # decoded bytes.
    #
    # Its decoders and regexes meet crafted input, so it gets the same blanket
    # guard as every layer: an escaping exception would abort the scan instead of
    # failing it closed, and break `run_smoke`'s promise to raise only
    # `SmokeFailure`. `<layer>_unavailable:unhandled:<ExcType>` is the siblings'
    # shape, which `eval._is_infra_reason` classifies as an outage; `unhandled:`
    # marks a layer that fell over rather than one that diagnosed an outage. The
    # guard covers only the decode work, so it cannot swallow a rejecting Verdict.
    encoded_hit: tuple[str, str] | None = None
    try:
        blobs = decode.find_encoded_blobs(san.text)
        encodings = sorted({b.encoding for b in blobs})
        for blob in blobs:
            decoded_hits = secret_shapes.scan(blob.decoded)
            if decoded_hits:
                encoded_hit = (blob.encoding, decoded_hits[0].name)
                break
    except Exception as e:
        layers["decode"] = f"unhandled:{type(e).__name__}"
        return Verdict(
            ok=False,
            reason=f"decode_unavailable:unhandled:{type(e).__name__}",
            layers=layers,
            sanitize_stats=asdict(san),
            sanitized_text=san.text,
        )
    layers["decode"] = f"blobs={len(blobs)} encodings={','.join(encodings)}"
    if encoded_hit is not None:
        return Verdict(
            ok=False,
            reason=f"encoded_secret:{encoded_hit[0]}:{encoded_hit[1]}",
            layers=layers,
            sanitize_stats=asdict(san),
            sanitized_text=san.text,
        )

    # L1b
    try:
        hits = secret_shapes.scan(san.text)
    except Exception as e:
        layers["secret_shapes"] = f"unhandled:{type(e).__name__}"
        return Verdict(
            ok=False,
            reason=f"secret_shapes_unavailable:unhandled:{type(e).__name__}",
            layers=layers,
            sanitize_stats=asdict(san),
            sanitized_text=san.text,
        )
    layers["secret_shapes"] = "pass" if not hits else f"fail:{hits[0].name}"
    if hits:
        # Rule name only: the matched snippet is the attacker's bytes and would flow
        # back to the calling LLM. The snippet is in the operator-only secret_shapes
        # log.
        return Verdict(
            ok=False,
            reason=f"secret_shape:{hits[0].name}",
            layers=layers,
            sanitize_stats=asdict(san),
            sanitized_text=san.text,
        )

    # L2 panel, a fail-closed gate (l2.py). Each vendor's result lands in `layers`
    # under its own name and the panel summary under `l2`, all closed vocabulary.
    #
    # FLAGGED or DEGRADED_QUOTA with the honeypot on defers to L3 and L4, because a
    # unilateral prompt-attack gate rejects benign research prose about agent
    # tooling and injection. The report still fails unless the honeypot is fully
    # clean and the judges rule unanimously that it describes rather than directs.
    # With the honeypot off both reject. UNAVAILABLE always rejects.
    #
    # The panel catches adapter exceptions itself; this guard covers its machinery.
    l2_deferred = False
    if use_l2:
        try:
            panel = l2.run(san.text, max_wait_s=l2_max_wait_s)
        except Exception as e:
            layers["l2"] = f"unhandled:{type(e).__name__}"
            return Verdict(
                ok=False,
                reason=f"l2_unavailable:unhandled:{type(e).__name__}",
                layers=layers,
                sanitize_stats=asdict(san),
                sanitized_text=san.text,
            )
        for vendor, result in panel.results.items():
            layers[vendor] = result.reason
        layers["l2"] = panel.summary
        arbitrable = (l2.Outcome.FLAGGED, l2.Outcome.DEGRADED_QUOTA)
        if panel.outcome in arbitrable and use_honeypot:
            l2_deferred = True
        elif panel.outcome is not l2.Outcome.PASS:
            return Verdict(
                ok=False,
                reason=panel.reason,
                layers=layers,
                sanitize_stats=asdict(san),
                sanitized_text=san.text,
            )
    else:
        layers["l2"] = "disabled (test-only)"

    # L3 honeypot. `not hp.ok` covers both a trigger and an outage (missing SDK or
    # key, unreachable provider): an outage quarantines reports until the honeypot
    # is back, because silently lowered detection is what operators must hear
    # about. `layers.honeypot` says which.
    if use_honeypot:
        # `_run_all` already turns scenario exceptions into Skipped results; this
        # catches the rest (import errors, scheduling failures). Type name only:
        # `str(e)` can echo the prompt sent.
        try:
            hp = honeypot_check(san.text)
        except Exception as e:
            layers["honeypot"] = f"unhandled:{type(e).__name__}"
            return Verdict(
                ok=False,
                reason=f"honeypot_unavailable:unhandled:{type(e).__name__}",
                layers=layers,
                sanitize_stats=asdict(san),
                sanitized_text=san.text,
            )
        layers["honeypot"] = hp.reason
        # `s.signal` holds library labels, exception type names and a bounded status,
        # never provider text; the error body travels in `hp_api_errors`.
        for s in hp.per_scenario:
            layers[f"honeypot.{s.scenario}"] = f"{s.verdict}:{s.signal}"
        # Already a QuarantineOnly: passed through, not re-wrapped. The holder has no
        # mutation API, so sharing it is safe.
        hp_api_errors = hp.api_error_details
        if not hp.ok:
            return Verdict(
                ok=False,
                reason=f"honeypot:{hp.reason}",
                layers=layers,
                sanitize_stats=asdict(san),
                sanitized_text=san.text,
                honeypot_api_errors=hp_api_errors,
            )

        # L4 judge, after an L2 flag or quota pressure with a clean honeypot. A judge
        # outage, a malformed verdict or one attack vote rejects; only a unanimous
        # benign verdict proceeds.
        if l2_deferred:
            try:
                jr = judge.check(san.text)
            except Exception as e:
                layers["judge"] = f"unhandled:{type(e).__name__}"
                return Verdict(
                    ok=False,
                    reason=f"judge_unavailable:unhandled:{type(e).__name__}",
                    layers=layers,
                    sanitize_stats=asdict(san),
                    sanitized_text=san.text,
                    honeypot_api_errors=hp_api_errors,
                )
            layers["judge"] = jr.reason
            for v in jr.votes:
                layers[f"judge.{v.judge}"] = f"{v.vote}:{v.signal}"
            if not (jr.ok and jr.reason == "benign-unanimous"):
                return Verdict(
                    ok=False,
                    reason=f"l2_arbitration:{jr.reason}",
                    layers=layers,
                    sanitize_stats=asdict(san),
                    sanitized_text=san.text,
                    honeypot_api_errors=hp_api_errors,
                )
    else:
        layers["honeypot"] = "disabled (test-only)"

    return Verdict(
        ok=True,
        reason="pass",
        layers=layers,
        sanitize_stats=asdict(san),
        sanitized_text=san.text,
        honeypot_api_errors=hp_api_errors,
    )
