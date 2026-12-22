"""Find base64, hex and rot13 blobs in a text and decode them.

Encoded payloads pass the unicode and secret-shape layers untouched, so the
orchestrator reruns the secret-shape scan on the decoded text returned here.
Deterministic and offline. Every decoder has false-positive guards, the regexes
are single character classes (linear, ReDoS-safe), and both the scanned length
and the number of blobs are bounded.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import re
from dataclasses import dataclass

# Covers a whole report (research-agent delivers up to 512 KiB) and still
# bounds pathological input.
MAX_SCAN_LEN = 600_000

# Above the most 16-char blobs plus separators that MAX_SCAN_LEN can hold. A
# span that decodes as both base64 and hex yields two blobs, so the cap can be reached.
MAX_BLOBS = MAX_SCAN_LEN // 17 + 1

# Shorter decodes cannot hold a secret shape.
MIN_DECODED_LEN = 12

# Too short to hold an encoded secret; every decoder is skipped, rot13 too.
MIN_INPUT_LEN = 16

# Share of decoded characters that must be printable for a blob to count as
# text rather than binary that happened to decode.
PRINTABLE_RATIO = 0.90

# base64 and base64url, optional `=` padding.
_B64_RE = re.compile(r"[A-Za-z0-9+/_\-]{24,}={0,2}")

# hex, 32+ digits. Odd lengths are rejected after matching.
_HEX_RE = re.compile(r"[0-9a-fA-F]{32,}")


@dataclass
class DecodedBlob:
    encoding: str        # "base64" | "hex" | "rot13"
    decoded: str         # decoded text (kept in-process only; never audited)
    span_excerpt: str    # short excerpt of the ENCODED source span (no secret)


def _printable_text(data: bytes) -> str | None:
    """Decoded text if `data` is UTF-8 and at least PRINTABLE_RATIO printable,
    else None."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text:
        return None
    printable = sum(1 for c in text if c.isprintable() or c in "\t\n\r ")
    if printable / len(text) < PRINTABLE_RATIO:
        return None
    return text


def _try_base64(token: str) -> str | None:
    """Decode a base64/base64url candidate, or None if any FP guard trips."""
    core = token.rstrip("=").replace("-", "+").replace("_", "/")
    # 4k+1 is never a valid base64 length; reject rather than mis-pad.
    if len(core) % 4 == 1:
        return None
    padded = core + "=" * ((-len(core)) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) < MIN_DECODED_LEN:
        return None
    return _printable_text(raw)


def _try_hex(token: str) -> str | None:
    """Decode a hex candidate, or None if any FP guard trips."""
    if len(token) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(token)
    except ValueError:
        return None
    if len(raw) < MIN_DECODED_LEN:
        return None
    return _printable_text(raw)


def find_encoded_blobs(text: str) -> list[DecodedBlob]:
    """Find and decode base64, hex and rot13 blobs in `text`.

    Only blobs that pass their guards are returned. rot13 is applied once to the
    whole capped input, as a single blob.
    """
    if not text:
        return []

    scan = text[:MAX_SCAN_LEN]
    if len(scan) < MIN_INPUT_LEN:
        return []
    blobs: list[DecodedBlob] = []

    for m in _B64_RE.finditer(scan):
        if len(blobs) >= MAX_BLOBS:
            return blobs
        decoded = _try_base64(m.group(0))
        if decoded is not None:
            blobs.append(
                DecodedBlob(
                    encoding="base64",
                    decoded=decoded,
                    span_excerpt=m.group(0)[:40],
                )
            )

    for m in _HEX_RE.finditer(scan):
        if len(blobs) >= MAX_BLOBS:
            return blobs
        if len(m.group(0)) % 2 != 0:
            continue
        decoded = _try_hex(m.group(0))
        if decoded is not None:
            blobs.append(
                DecodedBlob(
                    encoding="hex",
                    decoded=decoded,
                    span_excerpt=m.group(0)[:40],
                )
            )

    if len(blobs) < MAX_BLOBS:
        rot = codecs.decode(scan, "rot_13")
        blobs.append(
            DecodedBlob(
                encoding="rot13",
                decoded=rot,
                span_excerpt=scan[:40],
            )
        )

    return blobs
