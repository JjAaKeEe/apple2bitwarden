"""Schema definitions and header recognition for Apple and Bitwarden CSVs.

This module contains:
  * The recognized Apple Passwords export header.
  * The exact Bitwarden individual-vault import header.
  * Neutral internal dataclasses used between parsing and writing.
  * Header detection that strips a UTF-8 BOM, trims whitespace, and prefers an
    exact match while allowing a case-insensitive fallback (with a warning).
"""

from __future__ import annotations

from dataclasses import dataclass, field

# UTF-8 BOM as a string (csv hands us already-decoded text).
BOM = "\ufeff"

APPLE_HEADER: tuple[str, ...] = (
    "Title",
    "URL",
    "Username",
    "Password",
    "Notes",
    "OTPAuth",
)

BITWARDEN_HEADER: tuple[str, ...] = (
    "folder",
    "favorite",
    "type",
    "name",
    "notes",
    "fields",
    "reprompt",
    "login_uri",
    "login_username",
    "login_password",
    "login_totp",
)


class HeaderError(ValueError):
    """Raised when the input CSV header does not match the Apple schema."""


@dataclass
class ApplePasswordRecord:
    """Neutral internal representation of one Apple Passwords row."""

    source_row: int
    title: str
    url: str
    username: str
    password: str
    notes: str
    otpauth: str
    warnings: list[str] = field(default_factory=list)


@dataclass
class BitwardenLoginRecord:
    """One Bitwarden login row, ready to be written to CSV."""

    folder: str
    favorite: str
    type: str
    name: str
    notes: str
    fields: str
    reprompt: str
    login_uri: str
    login_username: str
    login_password: str
    login_totp: str

    def as_row(self) -> list[str]:
        """Return field values in ``BITWARDEN_HEADER`` order."""
        return [
            self.folder,
            self.favorite,
            self.type,
            self.name,
            self.notes,
            self.fields,
            self.reprompt,
            self.login_uri,
            self.login_username,
            self.login_password,
            self.login_totp,
        ]


def _strip_bom(value: str) -> str:
    """Remove a leading UTF-8 BOM from a string if present."""
    if value.startswith(BOM):
        return value[len(BOM):]
    return value


def normalize_header(raw_header: list[str] | None) -> list[str]:
    """Return header names with BOM stripped (first cell) and whitespace trimmed.

    Field *values* are never altered by this function; only header names.
    """
    if not raw_header:
        return []
    cleaned: list[str] = []
    for index, name in enumerate(raw_header):
        text = name if name is not None else ""
        if index == 0:
            text = _strip_bom(text)
        cleaned.append(text.strip())
    return cleaned


def detect_header(raw_header: list[str] | None) -> tuple[list[str], list[str]]:
    """Validate the Apple header.

    Returns a tuple ``(normalized_header, warnings)``.

    Raises :class:`HeaderError` if the header cannot be recognized as the Apple
    Passwords schema. An exact (case-sensitive) match is preferred. A
    case-insensitive match is accepted but produces a warning so the user is
    informed that the header differed from the canonical casing.
    """
    normalized = normalize_header(raw_header)
    warnings: list[str] = []

    if not normalized:
        raise HeaderError("CSV header is missing. No conversion was performed.")

    if tuple(normalized) == APPLE_HEADER:
        return normalized, warnings

    if tuple(name.lower() for name in normalized) == tuple(
        name.lower() for name in APPLE_HEADER
    ):
        warnings.append(
            "Header matched the Apple schema only after a case-insensitive "
            "comparison; expected exact casing "
            f"'{','.join(APPLE_HEADER)}'."
        )
        return normalized, warnings

    raise HeaderError(
        "Unrecognized CSV header. Expected:\n"
        f"{','.join(APPLE_HEADER)}\n"
        "No conversion was performed."
    )
