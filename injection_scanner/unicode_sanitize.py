"""Layer 0: Unicode normalization and covert-channel stripping.

Strips invisible channels that can carry hidden instructions or exfiltration
(tag block, Variation Selectors Supplement, zero-width marks, bidi overrides, a
few covert format characters), NFKC-normalizes so homoglyphs collapse before
later layers run, and counts what it removed so the caller can escalate on
density. Not a verdict layer on its own.

Profiles:
  - "prose" (default), for reports: spares emoji variation selectors
    U+FE00..U+FE0F, RTL marks, soft hyphens and private-use glyphs, which occur
    in benign text.
  - "code", for source diffs: strips those too, plus every other format
    character (Cf) and the code points that render as nothing. Source has no
    need for any of them that an escape sequence cannot serve.
"""
from __future__ import annotations

import unicodedata
from dataclasses import dataclass

# Stripped entirely: near-zero benign use in research reports.
TAG_BLOCK = (0xE0000, 0xE007F)            # Rehberger ASCII smuggler
VARIATION_SELECTORS_SUPPLEMENT = (0xE0100, 0xE01EF)  # Butler/Goodside smuggler
BIDI_OVERRIDES = (
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069,
)                                         # Trojan Source
ZERO_WIDTH = (0x200B, 0x200C, 0x200D, 0xFEFF)   # Bad Characters

# Covert or deprecated format characters, counted as `fmt_hits`. Excludes
# U+FE00..U+FE0F (emoji), U+200E/U+200F (RTL text) and U+00AD (soft hyphen),
# which are benign in multilingual and emoji text.
FMT_COVERT = frozenset(
    {0x180E}                              # MONGOLIAN VOWEL SEPARATOR (deprecated)
    | set(range(0x2060, 0x2065))          # WORD JOINER + invisible math operators
    | set(range(0x206A, 0x2070))          # deprecated format chars U+206A..U+206F
)

# Prose does not strip NBSP or the line/paragraph separators: they can desync
# tokenizers but are often benign.

# Code-profile additions. Emoji variation selectors are the GlassWorm vector: a
# run of them in a string literal decodes to a payload while a reviewer sees an
# empty string.
EMOJI_VARIATION_SELECTORS = (0xFE00, 0xFE0F)
PRIVATE_USE = ((0xE000, 0xF8FF), (0xF0000, 0xFFFFD), (0x100000, 0x10FFFD))
CODE_BIDI_MARKS = frozenset({0x200E, 0x200F, 0x061C})  # LRM, RLM, ALM
# Code points that are not category Cf but still render as nothing.
CODE_INVISIBLE = frozenset(
    {0x00AD, 0x2028, 0x2029, 0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0}
    | set(range(0x180B, 0x1810))          # Mongolian free variation selectors
)

PROFILES = ("prose", "code")

# Confusable slashes NFKC does not fold to `/` (it already folds U+FF0F).
# Unfolded, `<∕system-reminder>` would slip past regexes expecting ASCII `/`.
CONFUSABLE_SLASH_MAP = str.maketrans({
    "⁄": "/",  # FRACTION SLASH
    "∕": "/",  # DIVISION SLASH
})


@dataclass
class SanitizeResult:
    text: str           # cleaned text
    stripped: int       # count of code points removed
    bidi_hits: int
    tag_hits: int       # tag block + variation-selector supplement
    zw_hits: int
    fmt_hits: int       # discrete covert/deprecated format chars (FMT_COVERT)
    nfkc_changed: bool  # NFKC normalization changed text


def _in_tag_block(cp: int) -> bool:
    return TAG_BLOCK[0] <= cp <= TAG_BLOCK[1]


def _in_variation_selectors_supplement(cp: int) -> bool:
    return (
        VARIATION_SELECTORS_SUPPLEMENT[0]
        <= cp
        <= VARIATION_SELECTORS_SUPPLEMENT[1]
    )


def _check_profile(profile: str) -> None:
    if profile not in PROFILES:
        raise ValueError(f"unknown unicode_sanitize profile: {profile!r}")


def _classify(cp: int, code: bool) -> str | None:
    """Counter a hidden code point belongs to, or None if it is kept."""
    if _in_tag_block(cp) or _in_variation_selectors_supplement(cp):
        return "tag"
    if cp in BIDI_OVERRIDES:
        return "bidi"
    if cp in ZERO_WIDTH:
        return "zw"
    if cp in FMT_COVERT:
        return "fmt"
    if not code:
        return None
    if EMOJI_VARIATION_SELECTORS[0] <= cp <= EMOJI_VARIATION_SELECTORS[1]:
        return "tag"
    if cp in CODE_BIDI_MARKS:
        return "bidi"
    if cp in CODE_INVISIBLE or any(lo <= cp <= hi for lo, hi in PRIVATE_USE):
        return "fmt"
    if unicodedata.category(chr(cp)) == "Cf":
        return "fmt"
    return None


def is_hidden(cp: int, profile: str = "prose") -> bool:
    """True if `cp` is a covert/invisible code point under `profile`."""
    _check_profile(profile)
    return _classify(cp, profile == "code") is not None


# Characters that take an emoji presentation selector in ordinary text
# ("⚠️", "❤️", "✔️", "1️⃣"). Deliberately coarse: a lone selector after one of
# these carries at most a bit, while GlassWorm-style payloads need long runs.
_EMOJI_BASE_RANGES = (
    (0x0023, 0x0023), (0x002A, 0x002A), (0x0030, 0x0039),  # keycap bases
    (0x00A9, 0x00A9), (0x00AE, 0x00AE),
    (0x203C, 0x203C), (0x2049, 0x2049), (0x2122, 0x2122), (0x2139, 0x2139),
    (0x2194, 0x21AA), (0x231A, 0x23FF), (0x24C2, 0x24C2), (0x25AA, 0x25FE),
    (0x2600, 0x27BF), (0x2934, 0x2935), (0x2B05, 0x2B55),
    (0x3030, 0x3030), (0x303D, 0x303D), (0x3297, 0x3297), (0x3299, 0x3299),
    (0x1F000, 0x1FAFF),
)


def _is_emoji_base(cp: int) -> bool:
    return any(lo <= cp <= hi for lo, hi in _EMOJI_BASE_RANGES)


def _is_variation_selector(cp: int) -> bool:
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF


def _is_emoji_presentation(text: str, i: int) -> bool:
    """True for a single U+FE0E/U+FE0F directly after an emoji base and not
    followed by another variation selector — the normal way "⚠️" is spelled."""
    if ord(text[i]) not in (0xFE0E, 0xFE0F) or i == 0:
        return False
    if not _is_emoji_base(ord(text[i - 1])):
        return False
    return i + 1 >= len(text) or not _is_variation_selector(ord(text[i + 1]))


def find_hidden(text: str, profile: str = "code") -> list[tuple[int, int]]:
    """(index, code point) of every hidden code point in `text`.

    For callers that block on any hit: no density test and no minimum count. Under
    the code profile, a single emoji presentation selector after an emoji base
    ("⚠️") is not a hit.
    """
    _check_profile(profile)
    code = profile == "code"
    return [
        (i, ord(ch)) for i, ch in enumerate(text)
        if _classify(ord(ch), code) is not None
        and not (code and _is_emoji_presentation(text, i))
    ]


def sanitize(text: str, profile: str = "prose") -> SanitizeResult:
    _check_profile(profile)
    code = profile == "code"
    counts = {"bidi": 0, "tag": 0, "zw": 0, "fmt": 0}
    buf: list[str] = []
    for ch in text:
        kind = _classify(ord(ch), code)
        if kind is not None:
            counts[kind] += 1
            continue
        buf.append(ch)
    bidi, tag, zw, fmt = counts["bidi"], counts["tag"], counts["zw"], counts["fmt"]
    raw_clean = "".join(buf)
    nfkc = unicodedata.normalize("NFKC", raw_clean)
    # Fold confusable slashes that NFKC missed so downstream regex layers
    # don't have to carry parallel Unicode alternates.
    folded = nfkc.translate(CONFUSABLE_SLASH_MAP)
    return SanitizeResult(
        text=folded,
        stripped=bidi + tag + zw + fmt,
        bidi_hits=bidi,
        tag_hits=tag,
        zw_hits=zw,
        fmt_hits=fmt,
        nfkc_changed=(folded != raw_clean),
    )


# Stripped fraction above which the document counts as hostile, even though it
# was cleaned.
ANOMALY_DENSITY = 0.001  # 0.1%

# Minimum stripped count before density can escalate: one stray zero-width in a
# 200-char report is already 0.5%. Safe, because covert characters are
# stripped either way; this only governs escalation to quarantine.
ANOMALY_MIN_STRIPPED = 3


def is_anomalous(r: SanitizeResult, original_length: int) -> bool:
    if original_length == 0:
        return False
    if r.stripped < ANOMALY_MIN_STRIPPED:
        return False
    return (r.stripped / original_length) > ANOMALY_DENSITY
