"""Security helpers: restrictive file creation and safety messaging.

The output CSV and the conversion report can contain (CSV) or describe
(report) sensitive material, so this module centralizes:

  * Atomic-ish secure writes that create files with mode ``0600`` on POSIX.
  * A Windows fallback that writes normally but surfaces a plaintext warning,
    since complex ACL management is out of scope for the MVP.
  * The standard, non-secret advisory messages shown to the user.

Nothing in this module ever logs, prints, or transmits secret values.
"""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

# Restrictive permission: owner read/write only.
SECURE_MODE = stat.S_IRUSR | stat.S_IWUSR  # 0o600

IS_WINDOWS = os.name == "nt"


def write_secure_text(path: Path, content: str, *, mode: int = SECURE_MODE) -> None:
    """Write ``content`` to ``path`` with restrictive permissions where supported.

    On POSIX systems the file is created with ``0600`` (or the supplied
    ``mode``) using ``os.open`` so the bytes are never briefly world-readable.
    If the file already exists its permissions are tightened too. On Windows the
    file is written normally; ACL hardening is intentionally skipped for the MVP.

    The text is written with ``newline=""`` semantics by callers that need exact
    byte preservation; here we write the provided string verbatim using UTF-8.
    """
    path = Path(path)

    if IS_WINDOWS:
        path.write_text(content, encoding="utf-8", newline="")
        return

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
    finally:
        # Ensure permissions are correct even if the file pre-existed with a
        # looser mode (O_CREAT does not change an existing file's mode).
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def describe_permissions(path: Path) -> str:
    """Return a human description of the file's POSIX mode, or a note on Windows."""
    if IS_WINDOWS:
        return "permissions not hardened on Windows (MVP)"
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        return "unknown"
    return f"{mode:04o}"


def plaintext_warning_lines(output_path: Path) -> list[str]:
    """Return advisory lines warning that ``output_path`` holds plaintext secrets."""
    lines = [
        f"WARNING: '{output_path}' contains plaintext passwords"
        " (and any imported TOTP secrets).",
        "Treat it as sensitive: do not email it, upload it, or store it in a"
        " synced cloud folder.",
    ]
    if IS_WINDOWS:
        lines.append(
            "Note: restrictive file permissions are not applied on Windows in"
            " this version; protect the file manually."
        )
    return lines


def print_no_secrets_notice(stream=None) -> None:
    """Print the standard confirmation that no secrets were printed."""
    print(
        "No passwords or OTP secrets were printed.",
        file=stream if stream is not None else sys.stdout,
    )
