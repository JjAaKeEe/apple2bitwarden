"""Validation of a generated Bitwarden import CSV.

``validate-bitwarden`` confirms that an output file structurally matches the
expected Bitwarden import schema before the user imports it. It checks the
header and per-row shape only; it never inspects or prints secret values.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from pathlib import Path

from .schemas import BITWARDEN_HEADER, normalize_header


@dataclass
class ValidationResult:
    """Outcome of validating a Bitwarden CSV (no secrets retained)."""

    ok: bool
    data_rows: int
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


class ValidationError(Exception):
    """Raised when the file cannot be read at all (hard error)."""


def validate_bitwarden_csv(path: str | Path) -> ValidationResult:
    """Validate the Bitwarden CSV at ``path``.

    Returns a :class:`ValidationResult`. Raises :class:`ValidationError` only for
    unreadable / non-UTF-8 files; schema problems are reported as errors within
    the result so the caller can present them cleanly.
    """
    p = Path(path)
    if not p.exists():
        raise ValidationError(f"File does not exist: {p}")
    if not p.is_file():
        raise ValidationError(f"Path is not a file: {p}")

    errors: list[str] = []
    warnings: list[str] = []
    data_rows = 0

    try:
        with open(p, "r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.reader(handle)
            try:
                raw_header = next(reader)
            except StopIteration:
                return ValidationResult(
                    ok=False,
                    data_rows=0,
                    errors=["File is empty; no header found."],
                )

            header = tuple(normalize_header(raw_header))
            if header != BITWARDEN_HEADER:
                errors.append(
                    "Header does not match the Bitwarden import schema. Expected:\n"
                    f"  {','.join(BITWARDEN_HEADER)}"
                )
                # Without a known header, per-row checks are not meaningful.
                return ValidationResult(ok=False, data_rows=0, errors=errors)

            expected_len = len(header)
            type_index = header.index("type")
            for line_offset, row in enumerate(reader, start=2):
                if len(row) == 0:
                    continue
                data_rows += 1
                if len(row) != expected_len:
                    errors.append(
                        f"Row at line {line_offset} has {len(row)} columns; "
                        f"expected {expected_len}."
                    )
                    continue
                row_type = row[type_index].strip().lower()
                if row_type != "login":
                    warnings.append(
                        f"Row at line {line_offset} has type "
                        f"'{row[type_index]}' (expected 'login')."
                    )
    except UnicodeDecodeError as exc:
        raise ValidationError(
            f"File is not valid UTF-8: {exc.reason}"
        ) from exc
    except csv.Error as exc:
        # The csv message is not interpolated: it can reference the offending
        # line, and this command must never echo row content.
        raise ValidationError(
            "The file could not be parsed as CSV."
        ) from exc
    except OSError as exc:
        raise ValidationError(f"File cannot be read: {exc}") from exc

    if data_rows == 0:
        warnings.append("No data rows found (header only).")

    return ValidationResult(
        ok=not errors,
        data_rows=data_rows,
        errors=errors,
        warnings=warnings,
    )
