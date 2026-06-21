"""Core conversion logic: parse Apple CSV, map to Bitwarden, detect duplicates.

This module is deliberately free of any I/O side effects beyond reading the
named input file. It never prints, logs, or transmits secret values. All values
from the input are preserved exactly when written to the Bitwarden CSV; the only
transformations are the explicit, documented ones (name fallback, optional URL
normalization, optional TOTP handling).
"""

from __future__ import annotations

import csv
import hashlib
import io
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .schemas import (
    APPLE_HEADER,
    BITWARDEN_HEADER,
    ApplePasswordRecord,
    BitwardenLoginRecord,
    HeaderError,
    detect_header,
)

# Notes longer than this many characters are flagged for review.
NOTES_LONG_THRESHOLD = 1000

# --- Warning codes (sanitized; safe to display) -----------------------------
W_MISSING_TITLE = "missing_title"
W_MISSING_URL = "missing_url"
W_MISSING_USERNAME = "missing_username"
W_MISSING_PASSWORD = "missing_password"
W_MISSING_USERNAME_AND_PASSWORD = "missing_username_and_password"
W_MISSING_TITLE_AND_URL = "missing_title_and_url"
W_OTPAUTH_MALFORMED = "otpauth_malformed"
W_URL_MALFORMED = "url_malformed"
W_DUPLICATE = "duplicate_candidate"
W_NOTES_NEWLINES = "notes_contain_newlines"
W_NOTES_LONG = "notes_very_long"
W_PASSWORD_WHITESPACE = "password_leading_trailing_whitespace"
W_NAME_FALLBACK_HOST = "name_fallback_hostname"
W_NAME_FALLBACK_UNTITLED = "name_fallback_untitled"
W_URL_NORMALIZED = "url_normalized"
W_OTP_IN_NOTES = "otpauth_appended_to_notes"

# Human-readable, secret-free labels for each warning code (used by the report).
WARNING_LABELS: dict[str, str] = {
    W_MISSING_TITLE: "Missing Title",
    W_MISSING_URL: "Missing URL",
    W_MISSING_USERNAME: "Missing Username",
    W_MISSING_PASSWORD: "Missing Password",
    W_MISSING_USERNAME_AND_PASSWORD: "Missing both Username and Password",
    W_MISSING_TITLE_AND_URL: "Missing both Title and URL",
    W_OTPAUTH_MALFORMED: "OTPAuth present but not an otpauth:// URI",
    W_URL_MALFORMED: "URL appears malformed",
    W_DUPLICATE: "Duplicate candidate",
    W_NOTES_NEWLINES: "Notes contain newlines",
    W_NOTES_LONG: "Notes are very long",
    W_PASSWORD_WHITESPACE: "Password has leading or trailing whitespace",
    W_NAME_FALLBACK_HOST: "Name fell back to URL hostname (Title was blank)",
    W_NAME_FALLBACK_UNTITLED: "Name fell back to 'Untitled Apple Password Row N'",
    W_URL_NORMALIZED: "URL was normalized (--normalize-url)",
    W_OTP_IN_NOTES: "Unknown OTPAuth value appended to notes (--append-unknown-totp-to-notes)",
}


class InputError(Exception):
    """Raised for hard errors related to reading or parsing the input file."""


@dataclass
class ConversionOptions:
    """User-selectable behaviors for a conversion."""

    folder: str = "Apple Passwords Backup"
    normalize_url: bool = False
    no_totp: bool = False
    append_unknown_totp_to_notes: bool = False


@dataclass
class DuplicateGroup:
    """A set of rows that look like duplicates under one heuristic."""

    kind: str
    rows: list[int]
    fingerprint: str


@dataclass
class ConversionResult:
    """Everything produced by a conversion, sufficient to report and to write."""

    apple_records: list[ApplePasswordRecord]
    bitwarden_records: list[BitwardenLoginRecord]
    duplicate_groups: list[DuplicateGroup]
    header_warnings: list[str]
    options: ConversionOptions
    otpauth_imported: int = 0
    otpauth_malformed: int = 0

    @property
    def rows_read(self) -> int:
        return len(self.apple_records)

    @property
    def rows_converted(self) -> int:
        return len(self.bitwarden_records)

    @property
    def rows_with_warnings(self) -> int:
        return sum(1 for r in self.apple_records if r.warnings)

    @property
    def duplicate_candidate_count(self) -> int:
        return len(self.duplicate_groups)

    def warning_counts(self) -> dict[str, int]:
        """Return a mapping of warning code -> number of rows with that code."""
        counts: dict[str, int] = {}
        for record in self.apple_records:
            for code in record.warnings:
                counts[code] = counts.get(code, 0) + 1
        return counts


# --- URL helpers ------------------------------------------------------------

def extract_host(url: str) -> str:
    """Return a lowercased hostname for ``url``, or "" if none can be found.

    Handles URLs with and without a scheme. Strips any userinfo and port.
    """
    candidate = url.strip()
    if not candidate:
        return ""
    parts = urlsplit(candidate)
    host = parts.netloc or parts.path
    host = host.split("/", 1)[0]
    if "@" in host:
        host = host.split("@", 1)[1]
    if host.startswith("[") and "]" in host:  # IPv6 literal
        return host[: host.index("]") + 1].lower()
    if ":" in host:
        host = host.split(":", 1)[0]
    return host.lower()


def normalize_url(url: str) -> str:
    """Trim whitespace and add ``https://`` only when the value looks domain-like.

    Conservative by design: a value that already has a scheme is only trimmed,
    and a schemeless value is only prefixed when it contains a dot and no
    internal whitespace.
    """
    trimmed = url.strip()
    if not trimmed:
        return trimmed
    if "://" in trimmed:
        return trimmed
    if "." in trimmed and not any(ch.isspace() for ch in trimmed):
        return "https://" + trimmed
    return trimmed


def looks_malformed_url(url: str) -> bool:
    """Heuristic check for a non-empty URL that is probably malformed."""
    candidate = url.strip()
    if not candidate:
        return False
    if any(ch.isspace() for ch in candidate):
        return True
    return extract_host(candidate) == ""


def fingerprint(text: str) -> str:
    """Return the first 12 hex chars of the SHA-256 of ``text`` (no secrets leak)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


# --- Reading ----------------------------------------------------------------

def read_apple_csv(path: str | Path) -> tuple[list[ApplePasswordRecord], list[str]]:
    """Read and parse the Apple CSV at ``path``.

    Returns ``(records, header_warnings)``. Raises :class:`InputError` for hard
    file/parse errors and :class:`~apple2bitwarden.schemas.HeaderError` for an
    unrecognized header.
    """
    p = Path(path)
    if not p.exists():
        raise InputError(f"Input file does not exist: {p}")
    if not p.is_file():
        raise InputError(f"Input path is not a file: {p}")

    records: list[ApplePasswordRecord] = []
    header_warnings: list[str] = []
    try:
        # utf-8-sig transparently strips a leading BOM and rejects non-UTF-8.
        with open(p, "r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.reader(handle)
            try:
                raw_header = next(reader)
            except StopIteration:
                raise HeaderError(
                    "CSV header is missing. No conversion was performed."
                )

            _, header_warnings = detect_header(raw_header)

            row_number = 0
            for raw in reader:
                if len(raw) == 0:
                    continue  # skip blank lines without counting them
                row_number += 1
                if len(raw) < len(APPLE_HEADER):
                    raw = raw + [""] * (len(APPLE_HEADER) - len(raw))
                title, url, username, password, notes, otpauth = raw[:6]
                records.append(
                    ApplePasswordRecord(
                        source_row=row_number,
                        title=title,
                        url=url,
                        username=username,
                        password=password,
                        notes=notes,
                        otpauth=otpauth,
                    )
                )
    except UnicodeDecodeError as exc:
        raise InputError(
            "Input file is not valid UTF-8 (or UTF-8 with BOM). "
            f"No conversion was performed. ({exc.reason})"
        ) from exc
    except csv.Error as exc:
        # The csv error message is not interpolated into the user-facing text:
        # it can reference the offending line and we never echo row content.
        raise InputError(
            "The input file could not be parsed as CSV. "
            "No conversion was performed."
        ) from exc
    except OSError as exc:
        raise InputError(f"Input file cannot be read: {exc}") from exc

    return records, header_warnings


# --- Conversion -------------------------------------------------------------

def _build_name(record: ApplePasswordRecord) -> tuple[str, str | None]:
    """Return ``(name, fallback_warning_code_or_None)`` per the fallback rules."""
    if record.title.strip():
        return record.title, None
    if record.url.strip():
        host = extract_host(record.url)
        if host:
            return host, W_NAME_FALLBACK_HOST
    return (
        f"Untitled Apple Password Row {record.source_row}",
        W_NAME_FALLBACK_UNTITLED,
    )


def _detect_duplicates(
    records: list[ApplePasswordRecord],
) -> list[DuplicateGroup]:
    """Find duplicate-candidate groups and flag participating records.

    Duplicate detection deliberately never uses the password value (not even
    hashed), so the report and any fingerprints cannot reveal anything about a
    password. Only URL/host, username, and title are considered.
    """
    primary: dict[str, list[int]] = {}
    title_user: dict[str, list[int]] = {}
    url_blank_user: dict[str, list[int]] = {}

    index_by_row: dict[int, ApplePasswordRecord] = {}

    for record in records:
        index_by_row[record.source_row] = record
        basis = extract_host(record.url) or record.url.strip().lower()
        user = record.username.strip().lower()

        if basis or user:
            primary.setdefault(f"{basis}|{user}", []).append(record.source_row)

        title = record.title.strip().lower()
        if title or user:
            title_user.setdefault(f"{title}|{user}", []).append(record.source_row)

        if basis and not user:
            url_blank_user.setdefault(basis, []).append(record.source_row)

    groups: list[DuplicateGroup] = []
    flagged: set[int] = set()
    seen_row_sets: set[tuple[int, ...]] = set()

    def collect(mapping: dict[str, list[int]], kind: str) -> None:
        for key, rows in mapping.items():
            if len(rows) >= 2:
                ordered = tuple(sorted(rows))
                if ordered in seen_row_sets:
                    # Same set of rows already reported under a more specific
                    # heuristic; don't double-count it.
                    continue
                seen_row_sets.add(ordered)
                groups.append(
                    DuplicateGroup(kind, list(ordered), fingerprint(key))
                )
                flagged.update(ordered)

    # Order matters: the most specific/explanatory heuristics come first so a
    # shared row set is attributed to them rather than a broader one.
    collect(primary, "URL/hostname + username")
    collect(title_user, "title + username")
    collect(url_blank_user, "URL + blank username")

    for row in flagged:
        record = index_by_row[row]
        if W_DUPLICATE not in record.warnings:
            record.warnings.append(W_DUPLICATE)

    groups.sort(key=lambda g: (g.rows[0], g.kind))
    return groups


def convert(
    records: list[ApplePasswordRecord],
    options: ConversionOptions,
    header_warnings: list[str] | None = None,
) -> ConversionResult:
    """Convert Apple records into Bitwarden records, attaching warnings."""
    bitwarden_records: list[BitwardenLoginRecord] = []
    otpauth_imported = 0
    otpauth_malformed = 0

    for record in records:
        w = record.warnings

        title_missing = not record.title.strip()
        url_missing = not record.url.strip()
        username_missing = not record.username.strip()
        password_missing = record.password == ""

        if title_missing:
            w.append(W_MISSING_TITLE)
        if url_missing:
            w.append(W_MISSING_URL)
        if username_missing:
            w.append(W_MISSING_USERNAME)
        if password_missing:
            w.append(W_MISSING_PASSWORD)
        if username_missing and password_missing:
            w.append(W_MISSING_USERNAME_AND_PASSWORD)
        if title_missing and url_missing:
            w.append(W_MISSING_TITLE_AND_URL)

        name, fallback_code = _build_name(record)
        if fallback_code:
            w.append(fallback_code)

        login_uri = record.url
        if options.normalize_url:
            normalized = normalize_url(record.url)
            if normalized != record.url:
                login_uri = normalized
                w.append(W_URL_NORMALIZED)
        if login_uri.strip() and looks_malformed_url(login_uri):
            w.append(W_URL_MALFORMED)

        notes = record.notes
        if "\n" in notes or "\r" in notes:
            w.append(W_NOTES_NEWLINES)
        if len(notes) > NOTES_LONG_THRESHOLD:
            w.append(W_NOTES_LONG)

        if record.password and record.password != record.password.strip():
            w.append(W_PASSWORD_WHITESPACE)

        login_totp = ""
        otp_trim = record.otpauth.strip()
        if otp_trim:
            if otp_trim.lower().startswith("otpauth://"):
                if not options.no_totp:
                    login_totp = record.otpauth
                    otpauth_imported += 1
            else:
                w.append(W_OTPAUTH_MALFORMED)
                otpauth_malformed += 1
                if options.append_unknown_totp_to_notes:
                    notes = (
                        f"{notes}\n{record.otpauth}" if notes else record.otpauth
                    )
                    w.append(W_OTP_IN_NOTES)

        bitwarden_records.append(
            BitwardenLoginRecord(
                folder=options.folder,
                favorite="0",
                type="login",
                name=name,
                notes=notes,
                fields="",
                reprompt="0",
                login_uri=login_uri,
                login_username=record.username,
                login_password=record.password,
                login_totp=login_totp,
            )
        )

    duplicate_groups = _detect_duplicates(records)

    return ConversionResult(
        apple_records=records,
        bitwarden_records=bitwarden_records,
        duplicate_groups=duplicate_groups,
        header_warnings=list(header_warnings or []),
        options=options,
        otpauth_imported=otpauth_imported,
        otpauth_malformed=otpauth_malformed,
    )


def render_bitwarden_csv(result: ConversionResult) -> str:
    """Render the Bitwarden CSV text, preserving all values exactly."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(list(BITWARDEN_HEADER))
    for record in result.bitwarden_records:
        writer.writerow(record.as_row())
    return buffer.getvalue()
