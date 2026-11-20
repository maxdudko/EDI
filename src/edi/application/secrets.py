"""Protected BYOK file. The value stays out of config, snapshots, and sandbox env.

The file is mode 0600. A symlink or any other mode is unreadable. This module
does not start a process and does not call a provider.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path

from edi.application.paths import (
    LayoutError,
    ensure_private_directory,
    read_private,
    write_private,
)

SECRET_FILENAME = "provider.secret"  # pragma: allowlist secret
KEY_NAME = "OPENAI_API_KEY"
# Same names the offline help test strips before launching the CLI.
BLOCKED_ENVIRONMENT = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENROUTER_API_KEY",
    "GEMINI_API_KEY",
    "EDI_CONFIG",
)


class SecretStatus(StrEnum):
    present = "present"
    absent = "absent"
    unreadable = "unreadable"


def secret_path(state: Path) -> Path:
    return state / SECRET_FILENAME


def provider_key(environ: Mapping[str, str], dotenv: Path) -> str:
    """Read the provider key. The process environment wins over the dotenv file."""
    existing = environ.get(KEY_NAME, "")
    if existing != "":
        return existing
    return _dotenv_value(dotenv, KEY_NAME)


def ensure_provider_secret(
    state: Path, environ: Mapping[str, str], dotenv: Path
) -> None:
    """Copy a missing secret once. An existing file is left in place."""
    if secret_status(state) is not SecretStatus.absent:
        return
    value = provider_key(environ, dotenv)
    if value == "":
        return
    try:
        install_secret(state, value)
    except (ValueError, LayoutError):
        return


def install_secret(state: Path, value: str) -> None:
    """Store a provider secret. Callers do not pass this value on a command line."""
    if len(value) < 8 or any(char in value for char in "\n\r\x00"):
        raise ValueError("secret must be one line of at least 8 characters")
    ensure_private_directory(state)
    path = secret_path(state)
    if path.is_symlink():
        raise LayoutError(path, "secret path is a symlink")
    write_private(path, value.encode("utf-8"))


def secret_status(state: Path) -> SecretStatus:
    """Report whether a mode-0600 secret file is present. This does not read it."""
    path = secret_path(state)
    if path.is_symlink():
        return SecretStatus.unreadable
    if not path.exists():
        return SecretStatus.absent
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
        return SecretStatus.unreadable
    return SecretStatus.present


def stored_secret(state: Path) -> str | None:
    """Return the secret for the trusted host, or None when it cannot be used."""
    if secret_status(state) is not SecretStatus.present:
        return None
    try:
        text = read_private(secret_path(state)).decode("utf-8")
    except (OSError, UnicodeError):
        return None
    if text == "":
        return None
    return text


def sandbox_environment(source: Mapping[str, str] | None = None) -> dict[str, str]:
    """Environment for a sandbox child. Provider variables are not copied.

    PATH is included only when it does not contain a blocked credential value
    from the same source mapping.
    """
    env = os.environ if source is None else source
    path = env.get("PATH")
    if path is None:
        return {}
    for name in BLOCKED_ENVIRONMENT:
        value = env.get(name)
        if value is not None and value != "" and value in path:
            return {}
    return {"PATH": path}


def _dotenv_value(path: Path, name: str) -> str:
    if not path.is_file() or path.is_symlink():
        return ""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        return ""
    prefix = f"{name}="
    for line in lines:
        raw = line.strip().removeprefix("export ")
        if not raw.startswith(prefix):
            continue
        value = raw.split("=", 1)[1].strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            return value[1:-1]
        return value
    return ""


def mask_text(text: str, secret: str | None) -> str:
    if secret is None or secret == "":
        return text
    return text.replace(secret, "********")
