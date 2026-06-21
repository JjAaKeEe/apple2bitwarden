"""Automated tests for apple2bitwarden.

Run with: python -m unittest discover -s tests
(or `python -m pytest` if pytest is installed.)
"""

from __future__ import annotations

import contextlib
import csv
import io
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path


def run_cli_quiet(args: list[str]) -> int:
    """Invoke the CLI while discarding its (non-secret) stdout/stderr output."""
    from apple2bitwarden import cli as _cli

    sink = io.StringIO()
    with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        return _cli.main(args)

# Make the src/ layout importable without installation.
SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from apple2bitwarden import cli  # noqa: E402
from apple2bitwarden.converter import (  # noqa: E402
    W_DUPLICATE,
    W_MISSING_PASSWORD,
    W_MISSING_TITLE_AND_URL,
    W_MISSING_URL,
    W_MISSING_USERNAME,
    W_NAME_FALLBACK_HOST,
    W_NAME_FALLBACK_UNTITLED,
    W_NOTES_LONG,
    W_NOTES_NEWLINES,
    W_OTPAUTH_MALFORMED,
    W_PASSWORD_WHITESPACE,
    W_URL_NORMALIZED,
    ApplePasswordRecord,
    ConversionOptions,
    convert,
    extract_host,
    normalize_url,
    read_apple_csv,
    render_bitwarden_csv,
)
from apple2bitwarden.report import build_report  # noqa: E402
from apple2bitwarden.schemas import (  # noqa: E402
    BITWARDEN_HEADER,
    HeaderError,
    detect_header,
)
from apple2bitwarden.validator import validate_bitwarden_csv  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
EXPECTED = Path(__file__).resolve().parent / "expected"


def parse_csv_text(text: str) -> list[list[str]]:
    return list(csv.reader(io.StringIO(text)))


def convert_fixture(name: str, **opt_kwargs) -> tuple:
    records, header_warnings = read_apple_csv(FIXTURES / name)
    options = ConversionOptions(**opt_kwargs)
    result = convert(records, options, header_warnings)
    return result


class GoldenOutputTests(unittest.TestCase):
    def test_basic_matches_golden_bytes(self):
        result = convert_fixture("apple_basic.csv")
        rendered = render_bitwarden_csv(result)
        expected = (EXPECTED / "bitwarden_basic.csv").read_text(encoding="utf-8")
        self.assertEqual(rendered, expected)

    def test_totp_matches_golden_bytes(self):
        result = convert_fixture("apple_totp.csv")
        rendered = render_bitwarden_csv(result)
        expected = (EXPECTED / "bitwarden_totp.csv").read_text(encoding="utf-8")
        self.assertEqual(rendered, expected)

    def test_output_header_is_exact(self):
        result = convert_fixture("apple_basic.csv")
        rows = parse_csv_text(render_bitwarden_csv(result))
        self.assertEqual(tuple(rows[0]), BITWARDEN_HEADER)


class ValuePreservationTests(unittest.TestCase):
    def setUp(self):
        self.result = convert_fixture("apple_edge_cases.csv")
        self.rows = parse_csv_text(render_bitwarden_csv(self.result))
        # Map name -> row for convenience (skip header).
        self.by_name = {row[3]: row for row in self.rows[1:]}

    def test_comma_in_password_preserved(self):
        self.assertEqual(self.by_name["Example"][9], "p,a,s,s")

    def test_quote_in_password_and_notes_preserved(self):
        row = self.by_name["QuoteTest"]
        self.assertEqual(row[9], 'pa"ss')
        self.assertEqual(row[4], 'note with "quote"')

    def test_multiline_note_preserved(self):
        row = self.by_name["Multiline"]
        self.assertEqual(row[4], "line one\nline two")

    def test_unicode_preserved(self):
        row = self.by_name["Unicode Tïtlé"]
        self.assertEqual(row[8], "üser")
        self.assertEqual(row[9], "sëcrét")
        self.assertEqual(row[4], "Ünïcøde note")

    def test_emoji_preserved(self):
        row = self.by_name["EmojiNote"]
        self.assertEqual(row[4], "emoji 🎉 note")

    def test_leading_space_password_preserved(self):
        row = self.by_name["LeadSpacePw"]
        self.assertEqual(row[9], " leadingspace")

    def test_trailing_space_password_preserved(self):
        row = self.by_name["TrailSpacePw"]
        self.assertEqual(row[9], "trailingspace ")

    def test_round_trip_field_counts(self):
        for row in self.rows:
            self.assertEqual(len(row), len(BITWARDEN_HEADER))


class WarningTests(unittest.TestCase):
    def test_missing_url_and_username_flags(self):
        result = convert_fixture("apple_edge_cases.csv")
        # NoURL row: has username+password, blank URL.
        nourl = next(r for r in result.apple_records if r.title == "NoURL")
        self.assertIn(W_MISSING_URL, nourl.warnings)

    def test_name_fallback_hostname(self):
        # Title blank, URL present.
        rec = ApplePasswordRecord(1, "", "https://fallback.example.com", "u", "p", "", "")
        result = convert([rec], ConversionOptions())
        self.assertEqual(result.bitwarden_records[0].name, "fallback.example.com")
        self.assertIn(W_NAME_FALLBACK_HOST, rec.warnings)

    def test_name_fallback_untitled(self):
        rec = ApplePasswordRecord(7, "", "", "u", "p", "", "")
        result = convert([rec], ConversionOptions())
        self.assertEqual(
            result.bitwarden_records[0].name, "Untitled Apple Password Row 7"
        )
        self.assertIn(W_NAME_FALLBACK_UNTITLED, rec.warnings)
        self.assertIn(W_MISSING_TITLE_AND_URL, rec.warnings)

    def test_missing_password_flag(self):
        rec = ApplePasswordRecord(1, "T", "https://x.com", "user", "", "", "")
        convert([rec], ConversionOptions())
        self.assertIn(W_MISSING_PASSWORD, rec.warnings)

    def test_password_whitespace_flag_but_value_preserved(self):
        rec = ApplePasswordRecord(1, "T", "https://x.com", "user", " pw ", "", "")
        result = convert([rec], ConversionOptions())
        self.assertIn(W_PASSWORD_WHITESPACE, rec.warnings)
        self.assertEqual(result.bitwarden_records[0].login_password, " pw ")

    def test_notes_newlines_flag(self):
        rec = ApplePasswordRecord(1, "T", "https://x.com", "u", "p", "a\nb", "")
        convert([rec], ConversionOptions())
        self.assertIn(W_NOTES_NEWLINES, rec.warnings)

    def test_notes_long_flag(self):
        long_note = "x" * 1001
        rec = ApplePasswordRecord(1, "T", "https://x.com", "u", "p", long_note, "")
        convert([rec], ConversionOptions())
        self.assertIn(W_NOTES_LONG, rec.warnings)

    def test_missing_username_flag(self):
        rec = ApplePasswordRecord(1, "T", "https://x.com", "", "p", "", "")
        convert([rec], ConversionOptions())
        self.assertIn(W_MISSING_USERNAME, rec.warnings)


class TotpTests(unittest.TestCase):
    def test_valid_totp_imported(self):
        result = convert_fixture("apple_totp.csv")
        valid = result.bitwarden_records[0]
        self.assertTrue(valid.login_totp.startswith("otpauth://"))
        self.assertEqual(result.otpauth_imported, 1)

    def test_malformed_totp_not_imported(self):
        result = convert_fixture("apple_totp.csv")
        malformed_apple = result.apple_records[1]
        malformed_bw = result.bitwarden_records[1]
        self.assertEqual(malformed_bw.login_totp, "")
        self.assertIn(W_OTPAUTH_MALFORMED, malformed_apple.warnings)
        self.assertEqual(result.otpauth_malformed, 1)

    def test_no_totp_option_skips_valid(self):
        result = convert_fixture("apple_totp.csv", no_totp=True)
        self.assertEqual(result.bitwarden_records[0].login_totp, "")
        self.assertEqual(result.otpauth_imported, 0)

    def test_append_unknown_totp_to_notes(self):
        result = convert_fixture(
            "apple_totp.csv", append_unknown_totp_to_notes=True
        )
        malformed_bw = result.bitwarden_records[1]
        self.assertIn("ABC123SECRET", malformed_bw.notes)


class DuplicateTests(unittest.TestCase):
    def test_duplicate_detection_flags_rows(self):
        result = convert_fixture("apple_duplicates.csv")
        flagged = {
            r.source_row for r in result.apple_records if W_DUPLICATE in r.warnings
        }
        # Rows 1 & 2 share url+username; rows 4 & 5 share url with blank username.
        self.assertIn(1, flagged)
        self.assertIn(2, flagged)
        self.assertIn(4, flagged)
        self.assertIn(5, flagged)
        # Row 6 is unique.
        self.assertNotIn(6, flagged)

    def test_duplicate_groups_have_fingerprints(self):
        result = convert_fixture("apple_duplicates.csv")
        self.assertGreaterEqual(len(result.duplicate_groups), 1)
        for group in result.duplicate_groups:
            self.assertRegex(group.fingerprint, r"^[0-9a-f]{12}$")
            self.assertGreaterEqual(len(group.rows), 2)

    def test_shared_password_is_not_a_duplicate_signal(self):
        # Same URL and same password but different usernames must NOT be flagged
        # as duplicates: password values are never used for duplicate detection.
        records = [
            ApplePasswordRecord(1, "A", "https://shared.com", "alice", "samepw", "", ""),
            ApplePasswordRecord(2, "B", "https://shared.com", "bob", "samepw", "", ""),
        ]
        result = convert(records, ConversionOptions())
        self.assertEqual(result.duplicate_groups, [])
        for record in result.apple_records:
            self.assertNotIn(W_DUPLICATE, record.warnings)


class UrlTests(unittest.TestCase):
    def test_extract_host(self):
        self.assertEqual(extract_host("https://example.com/path"), "example.com")
        self.assertEqual(extract_host("example.com/x"), "example.com")
        self.assertEqual(extract_host("https://user:pw@host.com:8080/x"), "host.com")
        self.assertEqual(extract_host(""), "")

    def test_normalize_url_adds_scheme(self):
        self.assertEqual(normalize_url("example.com"), "https://example.com")
        self.assertEqual(normalize_url("  example.com  "), "https://example.com")
        self.assertEqual(normalize_url("https://x.com"), "https://x.com")
        self.assertEqual(normalize_url("not a url"), "not a url")

    def test_normalize_url_option_flags_and_changes(self):
        rec = ApplePasswordRecord(1, "T", "example.com", "u", "p", "", "")
        result = convert([rec], ConversionOptions(normalize_url=True))
        self.assertEqual(result.bitwarden_records[0].login_uri, "https://example.com")
        self.assertIn(W_URL_NORMALIZED, rec.warnings)

    def test_default_preserves_url_exactly(self):
        rec = ApplePasswordRecord(1, "T", "example.com", "u", "p", "", "")
        result = convert([rec], ConversionOptions())
        self.assertEqual(result.bitwarden_records[0].login_uri, "example.com")


class HeaderTests(unittest.TestCase):
    def test_exact_header_ok(self):
        header, warnings = detect_header(
            ["Title", "URL", "Username", "Password", "Notes", "OTPAuth"]
        )
        self.assertEqual(warnings, [])

    def test_bom_stripped(self):
        header, warnings = detect_header(
            ["\ufeffTitle", "URL", "Username", "Password", "Notes", "OTPAuth"]
        )
        self.assertEqual(header[0], "Title")
        self.assertEqual(warnings, [])

    def test_case_insensitive_warns(self):
        header, warnings = detect_header(
            ["title", "url", "username", "password", "notes", "otpauth"]
        )
        self.assertEqual(len(warnings), 1)

    def test_bad_header_raises(self):
        with self.assertRaises(HeaderError):
            detect_header(["foo", "bar"])


class FileIoTests(unittest.TestCase):
    def test_bom_and_crlf_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "bom_crlf.csv"
            content = (
                "Title,URL,Username,Password,Notes,OTPAuth\r\n"
                "Site,https://site.com,user,password,note,\r\n"
            )
            path.write_bytes(b"\xef\xbb\xbf" + content.encode("utf-8"))
            records, header_warnings = read_apple_csv(path)
            self.assertEqual(header_warnings, [])
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0].title, "Site")
            self.assertEqual(records[0].password, "password")

    def test_missing_input_raises(self):
        from apple2bitwarden.converter import InputError

        with self.assertRaises(InputError):
            read_apple_csv(Path("/nonexistent/path/to/file.csv"))

    def test_bad_header_file_raises(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "bad.csv"
            path.write_text("a,b,c\n1,2,3\n", encoding="utf-8")
            with self.assertRaises(HeaderError):
                read_apple_csv(path)

    def test_non_utf8_raises(self):
        from apple2bitwarden.converter import InputError

        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "latin1.csv"
            path.write_bytes(b"Title,URL,Username,Password,Notes,OTPAuth\n\xff\xfe\n")
            with self.assertRaises(InputError):
                read_apple_csv(path)


class ReportTests(unittest.TestCase):
    # Distinctive sentinel values that must never appear in a sanitized report.
    SENTINEL_TOKENS = [
        "SENTINELPASSWORDXYZ",
        "SENTINELUSER@EXAMPLE.COM",
        "SENTINELNOTE",
        "SENTINELTOTPSECRET",
        "sentinel.example.com",
    ]

    def test_report_has_no_secrets(self):
        records = [
            ApplePasswordRecord(
                1,
                "Sentinel Title",
                "https://sentinel.example.com",
                "SENTINELUSER@EXAMPLE.COM",
                "SENTINELPASSWORDXYZ",
                "SENTINELNOTE",
                "otpauth://totp/X:y?secret=SENTINELTOTPSECRET&issuer=X",
            ),
            ApplePasswordRecord(
                2,
                "Dup",
                "https://sentinel.example.com",
                "SENTINELUSER@EXAMPLE.COM",
                "SENTINELPASSWORDXYZ",
                "",
                "",
            ),
        ]
        result = convert(records, ConversionOptions())
        report = build_report(result)
        lowered = report.lower()
        for token in self.SENTINEL_TOKENS:
            self.assertNotIn(token.lower(), lowered, f"report leaked: {token}")

    def test_report_has_required_sections(self):
        result = convert_fixture("apple_duplicates.csv")
        report = build_report(result)
        for section in [
            "Summary",
            "Schema Detection",
            "Conversion Settings",
            "Warnings by Type",
            "Duplicate Candidates",
            "Rows Requiring Review",
            "Post-Import Cleanup Checklist",
        ]:
            self.assertIn(section, report)


class PermissionTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "POSIX permission test")
    def test_output_file_is_0600(self):
        with tempfile.TemporaryDirectory() as d:
            output = Path(d) / "out.csv"
            report = Path(d) / "report.txt"
            rc = run_cli_quiet(
                [
                    "convert",
                    str(FIXTURES / "apple_basic.csv"),
                    str(output),
                    "--report",
                    str(report),
                    "--overwrite",
                ]
            )
            self.assertEqual(rc, 0)
            mode = stat.S_IMODE(os.stat(output).st_mode)
            self.assertEqual(mode, 0o600)
            report_mode = stat.S_IMODE(os.stat(report).st_mode)
            self.assertEqual(report_mode, 0o600)


class CliTests(unittest.TestCase):
    def test_convert_refuses_existing_without_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            output = Path(d) / "out.csv"
            output.write_text("existing", encoding="utf-8")
            rc = run_cli_quiet(
                [
                    "convert",
                    str(FIXTURES / "apple_basic.csv"),
                    str(output),
                    "--report",
                    str(Path(d) / "r.txt"),
                ]
            )
            self.assertEqual(rc, cli.EXIT_HARD_ERROR)

    def test_strict_fails_on_warnings(self):
        with tempfile.TemporaryDirectory() as d:
            output = Path(d) / "out.csv"
            rc = run_cli_quiet(
                [
                    "convert",
                    str(FIXTURES / "apple_edge_cases.csv"),
                    str(output),
                    "--report",
                    str(Path(d) / "r.txt"),
                    "--overwrite",
                    "--strict",
                ]
            )
            self.assertEqual(rc, cli.EXIT_STRICT_FAILURE)
            self.assertFalse(output.exists())

    def test_validate_passes_on_generated_output(self):
        with tempfile.TemporaryDirectory() as d:
            output = Path(d) / "out.csv"
            run_cli_quiet(
                [
                    "convert",
                    str(FIXTURES / "apple_basic.csv"),
                    str(output),
                    "--report",
                    str(Path(d) / "r.txt"),
                    "--overwrite",
                ]
            )
            result = validate_bitwarden_csv(output)
            self.assertTrue(result.ok)
            self.assertEqual(result.data_rows, 2)

    def test_validate_fails_on_bad_header(self):
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "bad.csv"
            bad.write_text("a,b,c\n1,2,3\n", encoding="utf-8")
            result = validate_bitwarden_csv(bad)
            self.assertFalse(result.ok)


if __name__ == "__main__":
    unittest.main()
