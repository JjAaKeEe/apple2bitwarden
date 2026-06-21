# Security

## This tool processes plaintext password exports

Both the Apple Passwords CSV export and the Bitwarden import CSV produced by this
tool contain **plaintext passwords** (and, when present, plaintext TOTP/OTP
secrets). Treat every input and output file as highly sensitive.

## Handling rules

Do **not**:

- Email the CSV files.
- Upload the CSV files to any website or online "converter".
- Store the CSV files in a synced cloud folder (iCloud Drive, Dropbox, Google
  Drive, OneDrive, etc.) unless you have intentionally decided to and understand
  the risk.
- Commit the CSV files to a git repository.

Do:

- Run the tool locally on a machine you trust.
- Keep the files in a temporary local folder.
- Delete the plaintext exports after a successful import (see the cleanup
  checklist in the conversion report and the README).

## How the tool behaves

- **Offline.** It makes no network calls, sends no telemetry, and creates no
  analytics events.
- **Local files only.** It reads only the input path you provide and writes only
  to the output and report paths you provide. It does not silently create extra
  secret-bearing files.
- **No secret output.** It does not print passwords, OTP secrets, or full row
  contents to the terminal, and does not write them to debug logs.
- **Sanitized reports.** `conversion-report.txt` is sanitized by default: it
  contains only counts, row numbers, warning categories, and redacted SHA-256
  fingerprints (first 12 hex characters), not passwords, usernames, full URLs,
  notes, or OTP secrets, so it is safe to share for troubleshooting. (The
  separate output CSV always contains plaintext secrets, and
  `--append-unknown-totp-to-notes` writes OTP values into that CSV's notes.)
- **Duplicate detection ignores passwords.** Duplicate candidates are derived
  from URL/host, username, and title only -- never from password values or
  password hashes.

## File permissions

On macOS and Linux, the tool creates the output CSV and the report with mode
`0600` (owner read/write only).

On Windows, the MVP does not perform ACL hardening. The tool prints a warning
that the output file contains plaintext secrets; protect the file manually.

## The `--append-unknown-totp-to-notes` option

This optional flag appends OTPAuth values that are not valid `otpauth://` URIs
into the `notes` column so they are not lost. **This writes OTP secrets into the
notes field of the output CSV.** The tool prints a warning when this option is
used. Use it only if you understand and accept that consequence.

## No risk-free guarantee

This tool reduces some risks of manual CSV editing, but no guarantee is made
that its use is risk-free. You are handling plaintext secrets on your own
machine. Review the output and the report before importing, and delete the
plaintext files afterward.

## Reporting a vulnerability

This is a small, offline utility. If you discover a security issue (for example,
a path where a secret could be logged or leaked), please open an issue describing
the problem **without** including any real secret values.
