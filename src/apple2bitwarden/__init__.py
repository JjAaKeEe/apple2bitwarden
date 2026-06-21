"""Apple2Bitwarden Offline Converter.

A lightweight, offline, standard-library-only utility that converts an Apple
Passwords CSV export into a Bitwarden-compatible import CSV.

This package never makes network calls and never prints secret values.
"""

from __future__ import annotations

__version__ = "0.1.0"
__all__ = ["__version__", "main"]


def main(argv: list[str] | None = None) -> int:
    """Entry point shim so ``apple2bitwarden`` resolves without import cycles."""
    from .cli import main as _main

    return _main(argv)
