"""Symlink-safe file writes for directories that a same-uid attacker (such as
a prompt-injected agent) may manipulate.

Every write goes through a parent-directory fd opened with O_NOFOLLOW, so no
path component can be swapped for a symlink between the checks and the write.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def open_parent_dir(path: Path) -> int:
    """Open `path.parent` with O_DIRECTORY | O_NOFOLLOW.

    A symlinked parent fails (ELOOP, or ENOTDIR on kernels that report the
    O_DIRECTORY mismatch first). Writes relative to the fd land in that directory
    even if it is later renamed or replaced by a symlink.
    """
    return os.open(
        path.parent,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
    )


def atomic_write_excl(path: Path, content: str) -> None:
    """Write `content` to `path` atomically, failing if `path` exists.

    Created relative to the parent fd with O_EXCL | O_NOFOLLOW; a partial file is
    removed on failure.
    """
    parent_fd = open_parent_dir(path)
    name = path.name
    try:
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(name, flags, 0o600, dir_fd=parent_fd)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                fd = -1
                f.write(content)
        except Exception:
            try:
                os.unlink(name, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
            raise
        finally:
            if fd >= 0:
                os.close(fd)
    finally:
        os.close(parent_fd)


def append_jsonl_via_dirfd(path: Path, line: str) -> None:
    """Append one line to `path` through the same parent-fd guard as
    `atomic_write_excl`."""
    parent_fd = open_parent_dir(path)
    name = path.name
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(name, flags, 0o600, dir_fd=parent_fd)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(line)
    finally:
        os.close(parent_fd)


def write_rejection_audit(
    audit_path: Path,
    report_id: str,
    prompt_label: str,
    verdict,
    content: str,
) -> None:
    """Append a one-line JSON audit record for rejected content.

    The row carries the full suspected-injection bytes next to the verdict, for an
    operator reading from a terminal outside any LLM session; no LLM may read it
    back. Keep `audit_path` in a directory the agent's file-reading tools are
    deny-listed from. `audit_path.parent` must already exist. An OSError is
    reported to stderr without `content`.
    """
    import datetime
    record = {
        "ts": datetime.datetime.now(datetime.UTC).isoformat(),
        "report_id": report_id,
        "prompt": prompt_label[:300],
        "verdict": verdict.to_audit(),
        "report_text": content,
    }
    try:
        append_jsonl_via_dirfd(audit_path, json.dumps(record, default=str) + "\n")
    except OSError as e:
        print(
            f"injection-scanner: audit write failed for {report_id}: "
            f"{type(e).__name__}",
            file=sys.stderr,
        )
