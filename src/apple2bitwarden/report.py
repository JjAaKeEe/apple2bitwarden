"""Sanitized conversion report generation.

The report is intended to be safe to share: it contains only counts, row
numbers, warning categories, redacted fingerprints, and advisory text. It never
contains passwords, usernames, full URLs, notes, or OTP secrets.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from .converter import WARNING_LABELS, ConversionResult


def _format_settings(result: ConversionResult) -> list[str]:
    options = result.options
    return [
        "- Output target: Bitwarden individual vault CSV",
        f"- Folder: {options.folder}",
        f"- URL normalization: {'on' if options.normalize_url else 'off'}",
        f"- TOTP import: {'disabled' if options.no_totp else 'enabled'}",
        "- Append unknown OTPAuth to notes: "
        f"{'on' if options.append_unknown_totp_to_notes else 'off'}",
    ]


def build_report(
    result: ConversionResult,
    *,
    input_path: Path | None = None,
    output_path: Path | None = None,
    generated_at: datetime | None = None,
) -> str:
    """Build the full, sanitized report text for ``result``."""
    when = (generated_at or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")
    counts = result.warning_counts()

    lines: list[str] = []
    lines.append("Apple2Bitwarden Conversion Report")
    lines.append(f"Generated: {when}")
    lines.append("")

    # Summary
    lines.append("Summary")
    lines.append(f"- Input rows read: {result.rows_read}")
    lines.append(f"- Rows converted: {result.rows_converted}")
    lines.append(f"- Rows skipped: {result.rows_read - result.rows_converted}")
    lines.append(f"- Rows with warnings: {result.rows_with_warnings}")
    lines.append(f"- Duplicate candidate groups: {result.duplicate_candidate_count}")
    lines.append(f"- Rows with OTPAuth imported: {result.otpauth_imported}")
    lines.append("")

    # Schema Detection
    lines.append("Schema Detection")
    lines.append("- Detected Apple header: Title,URL,Username,Password,Notes,OTPAuth")
    lines.append("- Output target: Bitwarden individual vault CSV")
    for warning in result.header_warnings:
        lines.append(f"- Header note: {warning}")
    lines.append("")

    # Conversion Settings
    lines.append("Conversion Settings")
    lines.extend(_format_settings(result))
    lines.append("")

    # Warnings by Type
    lines.append("Warnings by Type")
    if counts:
        for code in sorted(counts, key=lambda c: WARNING_LABELS.get(c, c)):
            label = WARNING_LABELS.get(code, code)
            lines.append(f"- {label}: {counts[code]} rows")
    else:
        lines.append("- None")
    lines.append("")

    # Duplicate Candidates
    lines.append("Duplicate Candidates")
    if result.duplicate_groups:
        for index, group in enumerate(result.duplicate_groups, start=1):
            rows = ", ".join(str(r) for r in group.rows)
            lines.append(
                f"- Group {index}: rows {rows}, "
                f"match on {group.kind}, fingerprint {group.fingerprint}"
            )
    else:
        lines.append("- None")
    lines.append("")

    # Rows Requiring Review
    lines.append("Rows Requiring Review")
    review_rows = [r for r in result.apple_records if r.warnings]
    if review_rows:
        for record in review_rows:
            codes = ", ".join(
                WARNING_LABELS.get(code, code) for code in record.warnings
            )
            lines.append(f"- Row {record.source_row}: {codes}")
    else:
        lines.append("- None")
    lines.append("")

    # Post-Import Cleanup Checklist
    lines.append("Post-Import Cleanup Checklist")
    if output_path is not None:
        lines.append(f"- Import {output_path} into Bitwarden.")
    else:
        lines.append("- Import the generated CSV into Bitwarden.")
    lines.append("- Confirm the expected item count in Bitwarden.")
    lines.append("- Spot-check a few records.")
    if input_path is not None:
        lines.append(f"- Delete the Apple export CSV: {input_path}")
    else:
        lines.append("- Delete the Apple export CSV.")
    if output_path is not None:
        lines.append(f"- Delete the Bitwarden import CSV: {output_path}")
    else:
        lines.append("- Delete the Bitwarden import CSV.")
    lines.append("- Empty the trash securely if desired.")
    lines.append("")

    lines.append(
        "Note: this report is sanitized. It contains no passwords, usernames,"
        " full URLs, notes, or OTP secrets."
    )
    lines.append("")

    return "\n".join(lines)
