"""Secret loading with precedence FILE > env > keyring, loud on misconfiguration.

The FILE tier serves agenix-style secret managers, which decrypt a secret to a
file and pass its path in a `*_FILE` variable
(`LAKERA_API_KEY_FILE=/run/agenix/lakera-api-key`). A `*_FILE` that is set but
names a missing, unreadable or empty file is a botched mount: `load_key` raises
KeyConfigError and never falls through to a lower tier, which would hide the
failure. A keyring miss is not a misconfiguration and yields None.
"""
from __future__ import annotations

import os
import pathlib
import subprocess


class KeyConfigError(Exception):
    """Raised on a LOUD misconfiguration — a configured secret source that
    is broken (e.g. a `*_FILE` path that is set but missing / unreadable /
    empty). Never raised for mere absence of a source."""


def _keyring_env() -> dict[str, str]:
    """Ensure secret-tool can reach the user's D-Bus session bus. MCP-server
    subprocesses may not inherit DBUS_SESSION_BUS_ADDRESS; fall back to the
    systemd per-user path."""
    env = dict(os.environ)
    if "DBUS_SESSION_BUS_ADDRESS" not in env:
        bus = f"/run/user/{os.getuid()}/bus"
        if pathlib.Path(bus).exists():
            env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus}"
    if "XDG_RUNTIME_DIR" not in env:
        xdg = f"/run/user/{os.getuid()}"
        if pathlib.Path(xdg).is_dir():
            env["XDG_RUNTIME_DIR"] = xdg
    return env


def _keyring(keyring_key: str) -> str | None:
    """Best-effort keyring lookup. Absence (secret not found) and any
    unexpected secret-tool error both reduce to None — a keyring miss is not
    a misconfiguration, so it must not be loud."""
    try:
        r = subprocess.run(
            ["secret-tool", "lookup", "app", "research-agent", "key", keyring_key],
            capture_output=True, text=True, timeout=3,
            env=_keyring_env(),
        )
        return r.stdout.strip() or None
    except Exception:
        return None


def load_key(*, file_env: str, env_var: str, keyring_key: str) -> str | None:
    """Resolve a secret: FILE, then env, then keyring.

    If `file_env` is set, its file must be readable and non-blank, else
    KeyConfigError naming `file_env` and the path; the stripped contents are
    returned. Otherwise a non-empty `env_var`, otherwise `secret-tool`, where a
    miss or an error gives None. None means no source is configured; the caller
    decides whether that is fatal.
    """
    file_path = os.environ.get(file_env)
    if file_path is not None and file_path != "":
        p = pathlib.Path(file_path)
        try:
            raw = p.read_text(encoding="utf-8")
        except FileNotFoundError as e:
            raise KeyConfigError(
                f"{file_env} is set to {file_path!r} but that file does not "
                f"exist (botched agenix/secret mount)"
            ) from e
        except OSError as e:
            raise KeyConfigError(
                f"{file_env} is set to {file_path!r} but that file could not "
                f"be read: {type(e).__name__} (botched agenix/secret mount)"
            ) from e
        value = raw.strip()
        if not value:
            raise KeyConfigError(
                f"{file_env} is set to {file_path!r} but that file is empty / "
                f"whitespace-only (botched agenix/secret mount)"
            )
        return value

    env_value = os.environ.get(env_var)
    if env_value:
        return env_value

    return _keyring(keyring_key)
