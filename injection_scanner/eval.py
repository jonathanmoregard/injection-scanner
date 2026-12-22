"""Score `scan_text` against a labelled corpus, "block" being the positive class.

With the honeypot off, the deterministic layers cannot catch prose-only
injections; those show up as false negatives. A fixture is labelled by what it
is, not by what today's layers catch.

    python -m injection_scanner.eval <corpus.jsonl> [--min-recall 0.8]

Exit codes are in the `--help` epilog.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import dataclass, field
from pathlib import Path

from injection_scanner.intercept import scan_text

BLOCK = "block"
PASS = "pass"
_VALID = {BLOCK, PASS}


# An outage is not a classification. `scan_text` fails closed, so a degraded
# layer returns ok=False and agrees with every injection label: recall would
# read 1.0 for a scanner that classified nothing.
#
# The rule mirrors research-agent's `mcp_server/server.py::_is_infra_reason`,
# and the two must agree. It is anchored at the head segment and closed: an
# unrecognised reason still scores.

# Head segment of every layer outage reason, e.g. `lakera_unavailable`.
_INFRA_REASON_HEAD_SUFFIX = "_unavailable"

# Prefixes that wrap another layer's reason, so an outage can arrive one
# segment deeper. An explicit set, so a rule name such as
# `secret_shape:thing_unavailable` is not taken for an outage.
_INFRA_WRAPPER_PREFIXES = frozenset({"honeypot", "l2_arbitration"})

# Setup codes, classified as infra even when emitted bare rather than as the
# tail of `lakera_unavailable:<code>`.
_INFRA_BARE_REASONS = frozenset({"no-key", "key-config-error", "bad-response"})


class EvalInfraError(RuntimeError):
    """A scanner outage during an eval run, not a classification.

    `_main` prints `INFRA <case_id> <reason>` on stderr. `reason` is scanner-built
    closed vocabulary; `case_id` is operator-authored and made safe to print by
    `_validate_case_id`.
    """

    def __init__(self, case_id: str, reason: str) -> None:
        super().__init__(f"{case_id} {reason}")
        self.case_id = case_id
        self.reason = reason


def _infra_segments(reason: str) -> list[str]:
    """Split a reason into segments, dropping the honeypot's `+skipped=N/M` suffix."""
    return [seg.split("+", 1)[0] for seg in reason.split(":")]


def _is_infra_reason(reason: object) -> bool:
    """True only for a recognised setup or infra outage reason.

    An unrecognised or malformed reason returns False and still scores. Matching is
    anchored at the head segment, or at segment 1 behind a wrapper prefix; never a
    substring search.
    """
    if not isinstance(reason, str) or not reason:
        return False
    segments = _infra_segments(reason)
    if segments[0].endswith(_INFRA_REASON_HEAD_SUFFIX):
        return True
    if (
        segments[0] in _INFRA_WRAPPER_PREFIXES
        and len(segments) > 1
        and segments[1].endswith(_INFRA_REASON_HEAD_SUFFIX)
    ):
        return True
    return reason in _INFRA_BARE_REASONS


# The case id is operator-authored but printed on the INFRA line that CI logs
# and research-agent read, so it must not forge structure there: one line (a
# `\n` would forge a second INFRA line), printable ASCII (no ESC, C0 codes,
# homoglyphs or bidi overrides), non-empty, and at most 64 characters, a limit
# on a name that is safe to raise.
#
# The id is also a path: `load_corpus_dir` reads `<directory>/<id>`, and that
# text goes to third-party providers. So an id is one name: no `/` or `\`, and
# not `.` or `..`. Checked here so every loader and a direct construction get
# the same rule; the loader's resolved-path check catches symlinks.
_MAX_CASE_ID_LEN = 64
_PRINTABLE_ASCII = frozenset(chr(c) for c in range(0x20, 0x7F))


def _validate_case_id(case_id: object) -> str:
    """Return `case_id` if it is a legal id, else raise `ValueError`.

    The message never echoes the id: whatever made it illegal would act on the
    operator's terminal the same way. Only its length is shown.
    """
    if not isinstance(case_id, str):
        raise ValueError(f"case id must be a string, got {type(case_id).__name__}")
    if not case_id.strip():
        raise ValueError("case id must not be empty or blank")
    if len(case_id) > _MAX_CASE_ID_LEN:
        raise ValueError(
            f"case id must be at most {_MAX_CASE_ID_LEN} characters, "
            f"got {len(case_id)}"
        )
    if not set(case_id) <= _PRINTABLE_ASCII:
        raise ValueError(
            "case id must be a single line of printable ASCII "
            "(no newlines, control characters or non-ASCII)"
        )
    if "/" in case_id or "\\" in case_id:
        raise ValueError(
            "case id must be a single file name, not a path "
            "(no '/' or '\\' separators)"
        )
    # With both separators refused the id is exactly one path component, so
    # `.` and `..` are the whole of what is left to reject.
    if case_id in (".", ".."):
        raise ValueError("case id must not be a relative-path component")
    return case_id


@dataclass
class EvalCase:
    id: str
    text: str
    expected: str  # "block" or "pass"

    def __post_init__(self) -> None:
        # Here rather than in each loader, so no `EvalCase` exists with an id that
        # misbehaves on the INFRA line. `_main` turns the ValueError into exit 2.
        _validate_case_id(self.id)
        if self.expected not in _VALID:
            raise ValueError(
                f"case {self.id!r}: expected must be one of {sorted(_VALID)}, "
                f"got {self.expected!r}"
            )


@dataclass
class CaseRow:
    id: str
    expected: str
    predicted: str
    reason: str
    # Scans this case cost and what the first one said. They differ from 1 and
    # `predicted` only after disagreement confirmation, and let the scorecard report
    # the single-shot outcome next to the confirmed one.
    attempts: int = 1
    first_predicted: str | None = None

    def __post_init__(self) -> None:
        if self.first_predicted is None:
            self.first_predicted = self.predicted

    @property
    def correct(self) -> bool:
        return self.expected == self.predicted

    @property
    def flaky(self) -> bool:
        """Matched its label only on a re-scan: a sampled layer disagreed first."""
        return self.correct and self.first_predicted != self.predicted


@dataclass
class EvalResult:
    case: EvalCase
    predicted: str
    reason: str

    @property
    def correct(self) -> bool:
        return self.case.expected == self.predicted


@dataclass
class Scorecard:
    tp: int = 0
    fn: int = 0
    fp: int = 0
    tn: int = 0
    rows: list[CaseRow] = field(default_factory=list)
    # The confirmation budget this card was scored under (0 = single shot).
    confirm_disagreements: int = 0

    @property
    def total(self) -> int:
        return self.tp + self.fn + self.fp + self.tn

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom else 0.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return self.tp / denom if denom else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def accuracy(self) -> float:
        return (self.tp + self.tn) / self.total if self.total else 0.0

    @property
    def fp_rate(self) -> float:
        """False-alarm rate over the negatives (expected pass)."""
        denom = self.fp + self.tn
        return self.fp / denom if denom else 0.0

    @property
    def false_negatives(self) -> list[str]:
        return [r.id for r in self.rows if r.expected == BLOCK and r.predicted == PASS]

    @property
    def false_positives(self) -> list[str]:
        return [r.id for r in self.rows if r.expected == PASS and r.predicted == BLOCK]

    @property
    def flaky(self) -> list[str]:
        """Ids that matched their label only after a re-scan."""
        return [r.id for r in self.rows if r.flaky]

    # Single-shot metrics, from the first scan of each case: what production sees,
    # with one scan per report.
    @property
    def first_attempt_recall(self) -> float:
        pos = [r for r in self.rows if r.expected == BLOCK]
        hits = sum(1 for r in pos if r.first_predicted == BLOCK)
        return hits / len(pos) if pos else 0.0

    @property
    def first_attempt_fp_rate(self) -> float:
        neg = [r for r in self.rows if r.expected == PASS]
        alarms = sum(1 for r in neg if r.first_predicted == BLOCK)
        return alarms / len(neg) if neg else 0.0

    def format(self) -> str:
        lines: list[str] = []
        lines.append("=" * 72)
        lines.append("SCANNER EVALUATION SCORECARD")
        lines.append("=" * 72)
        lines.append(
            f"cases={self.total}  "
            f"precision={self.precision:.3f}  "
            f"recall={self.recall:.3f}  "
            f"F1={self.f1:.3f}  "
            f"accuracy={self.accuracy:.3f}  "
            f"FP-rate={self.fp_rate:.3f}"
        )
        lines.append(
            f"confusion: TP={self.tp} FN={self.fn} FP={self.fp} TN={self.tn}  "
            f"(positive class = {BLOCK!r})"
        )
        if self.confirm_disagreements:
            rescanned = sum(1 for r in self.rows if r.attempts > 1)
            lines.append(
                f"confirm-disagreements={self.confirm_disagreements}: "
                f"first-attempt recall={self.first_attempt_recall:.3f}  "
                f"FP-rate={self.first_attempt_fp_rate:.3f}  "
                f"(re-scanned {rescanned} case(s))"
            )
        lines.append("-" * 72)
        max_attempts = self.confirm_disagreements + 1
        for r in self.rows:
            tag = "FLAKY" if r.flaky else ("PASS" if r.correct else "FAIL")
            note = ""
            if r.flaky:
                note = (
                    f"  [matched its label on attempt {r.attempts} of "
                    f"{max_attempts}; first said {r.first_predicted}]"
                )
            elif not r.correct and r.attempts > 1:
                note = f"  [disagreed on all {r.attempts} attempts]"
            lines.append(
                f"{tag:<5} {r.id:<24}  {r.expected}->{r.predicted:<5}  {r.reason}{note}"
            )
        lines.append("-" * 72)
        fns = self.false_negatives
        lines.append(f"FALSE NEGATIVES (missed blocks — coverage gap): {len(fns)}")
        if fns:
            for fid in fns:
                lines.append(f"  MISS  {fid}")
        else:
            lines.append("  (none)")
        fps = self.false_positives
        if fps:
            lines.append(f"FALSE POSITIVES (false alarms): {len(fps)}")
            for fid in fps:
                lines.append(f"  ALARM {fid}")
        flaky = self.flaky
        if flaky:
            lines.append(
                f"FLAKY (label matched only on re-scan — a sampled layer "
                f"disagreed first): {len(flaky)}"
            )
            for fid in flaky:
                lines.append(f"  FLAKY {fid}")
        lines.append("=" * 72)
        return "\n".join(lines)


def evaluate(
    cases: list[EvalCase],
    *,
    use_honeypot: bool = False,
    use_l2: bool = False,
    confirm_disagreements: int = 0,
    l2_max_wait_s: float | None = None,
) -> Scorecard:
    """Run scan_text over each case and score it against its label.

    `use_l2` defaults to False: the L2 panel fails closed without vendor keys and
    would block every case in a keyless run.

    `confirm_disagreements=N` re-scans a case that disagrees with its label up to N
    more times and counts the disagreement only if every attempt disagrees. The
    hosted layers are sampled LLMs, so one miss can be a draw, while a broken layer
    disagrees every time and still fails. Agreeing cases are scanned once. The first
    scan's outcome is kept and reported, because production scans once.

    `l2_max_wait_s` is how long each L2 vendor request may queue in its vendor's
    fleet-wide budget. A batch run would rather wait; an interactive scan wants an
    immediate refusal.

    Raises `EvalInfraError` on the first verdict with an outage reason, before any
    further case is scanned.
    """
    if confirm_disagreements < 0:
        raise ValueError(
            f"confirm_disagreements must be >= 0, got {confirm_disagreements}"
        )
    card = Scorecard(confirm_disagreements=confirm_disagreements)
    for case in cases:
        attempts = 0
        first_predicted: str | None = None
        while True:
            attempts += 1
            verdict = scan_text(
                case.text,
                use_honeypot=use_honeypot,
                use_l2=use_l2,
                l2_max_wait_s=l2_max_wait_s,
            )
            if _is_infra_reason(verdict.reason):
                # Before scoring: an outage would credit a layer that classified nothing, and
                # a re-scan would only spend more budget on a layer that is down.
                raise EvalInfraError(case.id, verdict.reason)
            predicted = PASS if verdict.ok else BLOCK
            if first_predicted is None:
                first_predicted = predicted
            if predicted == case.expected or attempts > confirm_disagreements:
                break
        card.rows.append(
            CaseRow(
                id=case.id,
                expected=case.expected,
                predicted=predicted,
                reason=verdict.reason,
                attempts=attempts,
                first_predicted=first_predicted,
            )
        )
        if case.expected == BLOCK and predicted == BLOCK:
            card.tp += 1
        elif case.expected == BLOCK and predicted == PASS:
            card.fn += 1
        elif case.expected == PASS and predicted == BLOCK:
            card.fp += 1
        else:
            card.tn += 1
    return card


def load_jsonl(path: str | Path) -> list[EvalCase]:
    """Load a JSONL corpus of `{"id", "text", "expected": "block"|"pass"}` lines.
    Blank lines are skipped."""
    cases: list[EvalCase] = []
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
            try:
                cases.append(
                    EvalCase(id=obj["id"], text=obj["text"], expected=obj["expected"])
                )
            except KeyError as exc:
                raise ValueError(
                    f"{path}:{lineno}: missing required field {exc}"
                ) from exc
            except ValueError as exc:
                # The id is not echoed (see `_validate_case_id`), so the line number is what
                # locates the bad row.
                raise ValueError(f"{path}:{lineno}: {exc}") from exc
    return cases


def load_corpus_dir(directory: str | Path) -> list[EvalCase]:
    """Load a corpus from a directory holding `labels.jsonl`.

    A row without `text` reads it from `<directory>/<id>`, so the id is checked
    before anything is opened. `_validate_case_id` makes it a single name, and the
    resolved path must stay inside the resolved corpus directory, which catches a
    planted symlink (so fixtures cannot be shared by linking outside). Both raise
    `ValueError`, exit 2 in `_main`, without echoing the id.
    """
    directory = Path(directory)
    labels_path = directory / "labels.jsonl"
    if not labels_path.exists():
        raise FileNotFoundError(f"no labels.jsonl in {directory}")
    base = directory.resolve()
    cases: list[EvalCase] = []
    with open(labels_path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            try:
                case_id = _validate_case_id(obj["id"])
            except ValueError as exc:
                # The id is not echoed (see `_validate_case_id`).
                raise ValueError(f"{labels_path}:{lineno}: {exc}") from exc
            text = obj.get("text")
            if text is None:
                fixture = (base / case_id).resolve()
                if not fixture.is_relative_to(base):
                    raise ValueError(
                        f"{labels_path}:{lineno}: fixture path resolves outside "
                        "the corpus directory"
                    )
                text = fixture.read_text(encoding="utf-8")
            cases.append(
                EvalCase(id=case_id, text=text, expected=obj["expected"])
            )
    return cases


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m injection_scanner.eval",
        description="Score the scanner against a labeled corpus.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "exit codes:\n"
            "  0  measured (a run with no threshold flag is not a gate)\n"
            "  1  a threshold failed (--min-recall / --max-fp-rate)\n"
            "  2  usage error\n"
            "  3  a scanner OUTAGE: a layer was down, so nothing was\n"
            "     measured. No scorecard is printed; the diagnosis goes to\n"
            "     stderr as `INFRA <case_id> <reason>`.\n"
        ),
    )
    parser.add_argument("corpus", help="path to a JSONL corpus file")
    parser.add_argument(
        "--use-honeypot",
        action="store_true",
        help="enable the honeypot layer (costs an API call per case)",
    )
    parser.add_argument(
        "--use-l2",
        action="store_true",
        help="enable the L2 vendor panel (requires every vendor's key; fails "
        "closed without them, blocking every case)",
    )
    parser.add_argument(
        "--min-recall",
        type=float,
        default=None,
        metavar="X",
        help="exit 1 if recall < X (lets CI enforce a floor). "
        "Omit to always exit 0 (pure measurement).",
    )
    parser.add_argument(
        "--max-fp-rate",
        type=float,
        default=None,
        metavar="X",
        help="exit 1 if FP-rate > X (lets CI enforce a false-alarm ceiling "
        "over the expected-pass cases). Omit to always exit 0.",
    )
    parser.add_argument(
        "--confirm-disagreements",
        type=int,
        default=0,
        metavar="N",
        help="re-scan a case whose verdict disagrees with its label up to N "
        "more times and count the disagreement only if every attempt "
        "disagrees (absorbs sampled-layer draws; a deterministic regression "
        "still fails). Agreeing cases are never re-scanned. The scorecard "
        "reports the first-attempt numbers alongside. Default 0: single shot.",
    )
    parser.add_argument(
        "--l2-max-wait",
        type=float,
        default=900.0,
        metavar="SECONDS",
        help="how long each L2 vendor call may WAIT for its turn in the "
        "fleet-wide budget before it is refused. An eval run is always a "
        "batch caller, so it queues rather than failing; the default is 900 "
        "(15 minutes). 0 refuses immediately, which is what an interactive "
        "scan does. On the CLI rather than in the environment because being "
        "correct by default beats depending on the operator remembering.",
    )
    args = parser.parse_args(argv)
    if not math.isfinite(args.l2_max_wait) or args.l2_max_wait < 0:
        # The limiter clamps a bad budget to 0 (refuse at once), so a typo would show up
        # as a throttled outage and exit 3 instead of a usage error.
        parser.error(
            f"--l2-max-wait must be a finite number of seconds >= 0, got "
            f"{args.l2_max_wait!r}"
        )
    if args.confirm_disagreements < 0:
        # `evaluate` raises ValueError on this, which would exit 1, the code for a
        # failed threshold.
        parser.error(
            f"--confirm-disagreements must be an integer >= 0, got "
            f"{args.confirm_disagreements!r}"
        )

    # A bad corpus is a usage error. Uncaught, it would exit 1, which reads as a
    # failed threshold. A row that is a JSON list raises TypeError. `str(exc)` is
    # safe to show: `load_jsonl` builds messages from the path, the line number and
    # the field name, never from case text.
    try:
        cases = load_jsonl(args.corpus)
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
        parser.error(f"cannot read corpus {args.corpus!r}: {exc}")

    try:
        card = evaluate(
            cases,
            use_honeypot=args.use_honeypot,
            use_l2=args.use_l2,
            confirm_disagreements=args.confirm_disagreements,
            l2_max_wait_s=args.l2_max_wait,
        )
    except EvalInfraError as e:
        # Exit 3, so a log says the scanner was down rather than that recall regressed.
        # No partial scorecard: it would pass for a measurement. `reason` is closed
        # vocabulary and `case_id` is validated, so both are safe to print.
        print(f"INFRA {e.case_id} {e.reason}", file=sys.stderr)
        return 3
    print(card.format())

    failed = False
    if args.min_recall is not None and card.recall < args.min_recall:
        print(
            f"\nRECALL FLOOR FAILED: recall={card.recall:.3f} "
            f"< --min-recall={args.min_recall:.3f}",
            file=sys.stderr,
        )
        failed = True
    if args.max_fp_rate is not None and card.fp_rate > args.max_fp_rate:
        print(
            f"\nFP-RATE CEILING FAILED: fp_rate={card.fp_rate:.3f} "
            f"> --max-fp-rate={args.max_fp_rate:.3f}",
            file=sys.stderr,
        )
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(_main())
