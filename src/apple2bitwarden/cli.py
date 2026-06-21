"""Command-line interface for apple2bitwarden.

Commands:
  * inspect            Report schema/row counts/warnings/duplicates only.
  * convert            Convert an Apple CSV into a Bitwarden import CSV.
  * validate-bitwarden Check that an output file matches the Bitwarden schema.

This module performs all user-facing output. It never prints secret values.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .converter import (
    WARNING_LABELS,
    ConversionOptions,
    ConversionResult,
    InputError,
    convert,
    read_apple_csv,
    render_bitwarden_csv,
)
from .report import build_report
from .schemas import HeaderError
from .security import (
    describe_permissions,
    plaintext_warning_lines,
    print_no_secrets_notice,
    write_secure_text,
)
from .validator import ValidationError, validate_bitwarden_csv

# Exit codes.
EXIT_OK = 0
EXIT_HARD_ERROR = 1
EXIT_STRICT_FAILURE = 2
EXIT_VALIDATION_FAILED = 3

DEFAULT_FOLDER = "Apple Passwords Backup"
DEFAULT_REPORT = "conversion-report.txt"


def _add_conversion_options(parser: argparse.ArgumentParser) -> None:
    """Add the shared conversion-related flags to ``parser``."""
    parser.add_argument(
        "--folder",
        default=DEFAULT_FOLDER,
        help=f"Bitwarden folder name (default: {DEFAULT_FOLDER!r}).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat any row warning as a failure (no output is written).",
    )
    parser.add_argument(
        "--normalize-url",
        action="store_true",
        help=(
            "Opt-in (off by default): modify URLs by trimming whitespace and "
            "adding https:// to schemeless domain-like values."
        ),
    )
    parser.add_argument(
        "--no-totp",
        action="store_true",
        help="Do not import any OTPAuth values into login_totp.",
    )
    parser.add_argument(
        "--append-unknown-totp-to-notes",
        action="store_true",
        help=(
            "Append OTPAuth values that are not otpauth:// URIs to notes. "
            "WARNING: this writes OTP secrets into the notes column."
        ),
    )
    parser.add_argument(
        "--json-summary",
        dest="as_json",
        action="store_true",
        help=(
            "Print a machine-readable command summary. "
            "This is not a Bitwarden JSON import file."
        ),
    )
    parser.add_argument(
        "--verbose-safe",
        action="store_true",
        help="Print extra, secret-free detail (per-row warnings).",
    )


def build_parser() -> argparse.ArgumentParser:
    # allow_abbrev=False keeps flag parsing predictable: only exact flag names
    # are accepted, so e.g. "--json" is not silently treated as "--json-summary".
    parser = argparse.ArgumentParser(
        prog="apple2bitwarden",
        allow_abbrev=False,
        description=(
            "Offline converter from an Apple Passwords CSV export to a "
            "Bitwarden import CSV. Runs locally; makes no network calls."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"apple2bitwarden {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # inspect
    inspect_parser = subparsers.add_parser(
        "inspect",
        allow_abbrev=False,
        help="Report schema, row counts, warnings, and duplicates (no output CSV).",
    )
    inspect_parser.add_argument("input", help="Path to the Apple Passwords CSV.")
    inspect_parser.add_argument(
        "--report",
        default=None,
        help="Optional path to also write a sanitized report file.",
    )
    _add_conversion_options(inspect_parser)
    inspect_parser.set_defaults(func=cmd_inspect)

    # convert
    convert_parser = subparsers.add_parser(
        "convert",
        allow_abbrev=False,
        help="Convert an Apple Passwords CSV to a Bitwarden import CSV.",
    )
    convert_parser.add_argument("input", help="Path to the Apple Passwords CSV.")
    convert_parser.add_argument("output", help="Path for the Bitwarden import CSV.")
    convert_parser.add_argument(
        "--report",
        default=DEFAULT_REPORT,
        help=f"Path for the sanitized report (default: {DEFAULT_REPORT!r}).",
    )
    convert_parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow overwriting an existing output file.",
    )
    _add_conversion_options(convert_parser)
    convert_parser.set_defaults(func=cmd_convert)

    # validate-bitwarden
    validate_parser = subparsers.add_parser(
        "validate-bitwarden",
        allow_abbrev=False,
        help="Validate that a CSV matches the Bitwarden import schema.",
    )
    validate_parser.add_argument("file", help="Path to a Bitwarden import CSV.")
    validate_parser.add_argument(
        "--json-summary",
        dest="as_json",
        action="store_true",
        help=(
            "Print a machine-readable command summary. "
            "This is not a Bitwarden JSON import file."
        ),
    )
    validate_parser.add_argument(
        "--verbose-safe",
        action="store_true",
        help="Print extra, secret-free detail.",
    )
    validate_parser.set_defaults(func=cmd_validate)

    return parser


def _options_from_args(args: argparse.Namespace) -> ConversionOptions:
    return ConversionOptions(
        folder=args.folder,
        normalize_url=args.normalize_url,
        no_totp=args.no_totp,
        append_unknown_totp_to_notes=args.append_unknown_totp_to_notes,
    )


def _summary_dict(
    result: ConversionResult,
    *,
    command: str,
    input_path: Path,
    output_path: Path | None,
    report_path: Path | None,
) -> dict:
    return {
        "tool": "apple2bitwarden",
        "command": command,
        "input_file": str(input_path),
        "output_file": str(output_path) if output_path else None,
        "report_file": str(report_path) if report_path else None,
        "rows_read": result.rows_read,
        "rows_converted": result.rows_converted,
        "rows_with_warnings": result.rows_with_warnings,
        "duplicate_candidate_groups": result.duplicate_candidate_count,
        "rows_with_otpauth_imported": result.otpauth_imported,
        "otpauth_malformed": result.otpauth_malformed,
        "warning_counts": result.warning_counts(),
        "duplicates": [
            {"rows": g.rows, "kind": g.kind, "fingerprint": g.fingerprint}
            for g in result.duplicate_groups
        ],
        "header_warnings": result.header_warnings,
    }


def _print_verbose_safe(result: ConversionResult) -> None:
    counts = result.warning_counts()
    if counts:
        print("Warnings by type:")
        for code in sorted(counts, key=lambda c: WARNING_LABELS.get(c, c)):
            print(f"  - {WARNING_LABELS.get(code, code)}: {counts[code]} rows")
    review = [r for r in result.apple_records if r.warnings]
    if review:
        print("Rows requiring review:")
        for record in review:
            labels = ", ".join(
                WARNING_LABELS.get(code, code) for code in record.warnings
            )
            print(f"  - Row {record.source_row}: {labels}")
    if result.duplicate_groups:
        print("Duplicate candidate groups:")
        for index, group in enumerate(result.duplicate_groups, start=1):
            rows = ", ".join(str(r) for r in group.rows)
            print(
                f"  - Group {index}: rows {rows} "
                f"({group.kind}, fingerprint {group.fingerprint})"
            )


def _read_or_exit(input_path: Path):
    try:
        return read_apple_csv(input_path)
    except (InputError, HeaderError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(EXIT_HARD_ERROR)


def cmd_inspect(args: argparse.Namespace) -> int:
    input_path = Path(args.input)
    records, header_warnings = _read_or_exit(input_path)
    options = _options_from_args(args)
    result = convert(records, options, header_warnings)

    report_path = Path(args.report) if args.report else None
    if report_path is not None:
        report_text = build_report(
            result, input_path=input_path, output_path=None
        )
        try:
            write_secure_text(report_path, report_text)
        except OSError as exc:
            print(f"Error: cannot write report file: {exc}", file=sys.stderr)
            return EXIT_HARD_ERROR

    if args.as_json:
        summary = _summary_dict(
            result,
            command="inspect",
            input_path=input_path,
            output_path=None,
            report_path=report_path,
        )
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print("Apple2Bitwarden Offline Converter")
        print(f"Input file: {input_path}")
        if report_path is not None:
            print(f"Report file: {report_path}")
        print("Detected Apple header: Title,URL,Username,Password,Notes,OTPAuth")
        print(f"Rows read: {result.rows_read}")
        print(f"Rows with warnings: {result.rows_with_warnings}")
        print(f"Duplicate candidates: {result.duplicate_candidate_count}")
        print(f"Rows with OTPAuth: {result.otpauth_imported}")
        for warning in result.header_warnings:
            print(f"Note: {warning}")
        if args.verbose_safe:
            _print_verbose_safe(result)
        print_no_secrets_notice()

    if args.strict and result.rows_with_warnings > 0:
        print(
            "Strict mode: warnings present; see report for details.",
            file=sys.stderr,
        )
        return EXIT_STRICT_FAILURE
    return EXIT_OK


def cmd_convert(args: argparse.Namespace) -> int:
    input_path = Path(args.input)
    output_path = Path(args.output)
    report_path = Path(args.report)

    if output_path.exists() and not args.overwrite:
        print(
            f"Error: output file already exists: {output_path}\n"
            "Pass --overwrite to replace it.",
            file=sys.stderr,
        )
        return EXIT_HARD_ERROR

    records, header_warnings = _read_or_exit(input_path)
    options = _options_from_args(args)
    result = convert(records, options, header_warnings)

    if args.strict and result.rows_with_warnings > 0:
        print(
            "Strict mode: "
            f"{result.rows_with_warnings} row(s) have warnings; "
            "no output file was written.",
            file=sys.stderr,
        )
        if args.verbose_safe:
            _print_verbose_safe(result)
        return EXIT_STRICT_FAILURE

    csv_text = render_bitwarden_csv(result)
    try:
        write_secure_text(output_path, csv_text)
    except OSError as exc:
        print(f"Error: cannot write output file: {exc}", file=sys.stderr)
        return EXIT_HARD_ERROR

    report_text = build_report(
        result, input_path=input_path, output_path=output_path
    )
    try:
        write_secure_text(report_path, report_text)
    except OSError as exc:
        print(f"Error: cannot write report file: {exc}", file=sys.stderr)
        return EXIT_HARD_ERROR

    if args.as_json:
        summary = _summary_dict(
            result,
            command="convert",
            input_path=input_path,
            output_path=output_path,
            report_path=report_path,
        )
        summary["output_permissions"] = describe_permissions(output_path)
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return EXIT_OK

    print("Apple2Bitwarden Offline Converter")
    print(f"Input file: {input_path}")
    print(f"Output file: {output_path}")
    print(f"Report file: {report_path}")
    print(f"Rows read: {result.rows_read}")
    print(f"Rows converted: {result.rows_converted}")
    print(f"Rows with warnings: {result.rows_with_warnings}")
    print(f"Duplicate candidates: {result.duplicate_candidate_count}")
    print(f"Rows with OTPAuth: {result.otpauth_imported}")
    for warning in result.header_warnings:
        print(f"Note: {warning}")
    if options.append_unknown_totp_to_notes and result.otpauth_malformed:
        print(
            "WARNING: --append-unknown-totp-to-notes was used; the output file "
            "contains OTP secrets inside the notes column."
        )
    print_no_secrets_notice()
    for line in plaintext_warning_lines(output_path):
        print(line)
    if args.verbose_safe:
        _print_verbose_safe(result)
    print(f"Review {report_path} before importing into Bitwarden.")
    return EXIT_OK


def cmd_validate(args: argparse.Namespace) -> int:
    file_path = Path(args.file)
    try:
        result = validate_bitwarden_csv(file_path)
    except ValidationError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_HARD_ERROR

    if args.as_json:
        print(
            json.dumps(
                {
                    "tool": "apple2bitwarden",
                    "command": "validate-bitwarden",
                    "file": str(file_path),
                    "ok": result.ok,
                    "data_rows": result.data_rows,
                    "errors": result.errors,
                    "warnings": result.warnings,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        print("Apple2Bitwarden Bitwarden CSV Validation")
        print(f"File: {file_path}")
        print(f"Data rows: {result.data_rows}")
        print(f"Result: {'PASS' if result.ok else 'FAIL'}")
        for error in result.errors:
            print(f"Error: {error}")
        if args.verbose_safe or not result.ok:
            for warning in result.warnings:
                print(f"Warning: {warning}")
        print_no_secrets_notice()

    return EXIT_OK if result.ok else EXIT_VALIDATION_FAILED


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
