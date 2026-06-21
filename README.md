# Apple2Bitwarden

Offline Apple Passwords CSV to Bitwarden CSV converter.

Apple Passwords exports plaintext CSV files. This tool converts that local CSV
into Bitwarden's individual-vault CSV import format without uploading the file to
a web service. It validates the input, detects likely duplicates, and writes a
sanitized report. It is a conversion utility, not an automatic sync tool.

> **Security warning:** the Apple export and the generated Bitwarden CSV both
> contain plaintext passwords (and any TOTP secrets). Keep them local, import
> them, then delete them. See [SECURITY.md](SECURITY.md).

## Quickstart

1. Export passwords from Apple Passwords as a CSV file.
2. Inspect the file:

   ```bash
   apple2bitwarden inspect apple-passwords.csv
   ```

3. Convert it:

   ```bash
   apple2bitwarden convert apple-passwords.csv bitwarden-import.csv
   ```

4. Validate the generated Bitwarden CSV:

   ```bash
   apple2bitwarden validate-bitwarden bitwarden-import.csv
   ```

5. Import `bitwarden-import.csv` into Bitwarden using Bitwarden's CSV import option.
6. After confirming the import, delete both plaintext CSV files:

   ```bash
   rm apple-passwords.csv bitwarden-import.csv
   ```

   Use the deletion method appropriate for your system.

## Which files contain secrets

| File | Contains secrets? | Keep? |
|---|---:|---|
| Apple export CSV | Yes | Delete after import |
| Bitwarden import CSV | Yes | Delete after import |
| `conversion-report.txt` | No, sanitized by default | Optional |

## What this tool does

- Reads an Apple Passwords CSV export.
- Writes a Bitwarden individual-vault import CSV.
- Preserves usernames, passwords, URLs, notes, and valid OTPAuth values exactly.
- Produces a sanitized `conversion-report.txt` that is safe to share.
- Warns on duplicate candidates and on missing/malformed fields.
- Sets restrictive file permissions (`0600`) on output where supported.

## What this tool does NOT do

- It does not upload anything, call any API, or send telemetry.
- It does not sync Apple Passwords and Bitwarden.
- It does not connect to your Bitwarden vault or de-duplicate automatically.
- It does not import passkeys, Wi-Fi passwords, Sign in with Apple grants,
  attachments, cards, or identities.

## Supported Apple CSV schema

The input must have exactly this header (a leading UTF-8 BOM is tolerated):

```
Title,URL,Username,Password,Notes,OTPAuth
```

## Supported Bitwarden CSV schema

The output uses the Bitwarden individual-vault header:

```
folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
```

## Field mapping

| Apple      | Bitwarden        |
| ---------- | ---------------- |
| `Title`    | `name`           |
| `URL`      | `login_uri`      |
| `Username` | `login_username` |
| `Password` | `login_password` |
| `Notes`    | `notes`          |
| `OTPAuth`  | `login_totp` (only when it begins with `otpauth://`) |

Fixed values: `folder = Apple Passwords Backup`, `favorite = 0`, `type = login`,
`fields = ` (blank), `reprompt = 0`.

## Install

Requires Python 3.10+ and no third-party dependencies. Install into a local
virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

This provides the `apple2bitwarden` command. You can also run it without
installing via `python -m apple2bitwarden` from the source tree.

## Usage

### Inspect (no output file)

Report schema, row counts, warnings, and duplicate candidates without producing
the Bitwarden CSV:

```bash
apple2bitwarden inspect apple-passwords.csv
```

### Convert

```bash
apple2bitwarden convert apple-passwords.csv bitwarden-import.csv
```

Example output:

```
Apple2Bitwarden Offline Converter
Input file: apple-passwords.csv
Output file: bitwarden-import.csv
Report file: conversion-report.txt
Rows read: 428
Rows converted: 428
Rows with warnings: 17
Duplicate candidates: 6
Rows with OTPAuth: 22
No passwords or OTP secrets were printed.
Review conversion-report.txt before importing into Bitwarden.
```

By default, `convert` writes a sanitized report named `conversion-report.txt` in
the current directory. Use `--report path/to/report.txt` to choose a different
location.

### Validate

Check that a generated file matches the Bitwarden import schema:

```bash
apple2bitwarden validate-bitwarden bitwarden-import.csv
```

## Options

Required / common:

| Flag | Meaning |
| ---- | ------- |
| `--folder NAME` | Bitwarden folder name (default `Apple Passwords Backup`). |
| `--report PATH` | Report path (convert default `conversion-report.txt`). |
| `--overwrite` | Allow replacing an existing output file (convert only). |
| `--strict` | Treat any row warning as a failure; no output is written. |

Nice-to-have:

| Flag | Meaning |
| ---- | ------- |
| `--normalize-url` | Trim URLs and add `https://` to schemeless domain-like values. |
| `--no-totp` | Do not import any OTPAuth values. |
| `--append-unknown-totp-to-notes` | Append non-`otpauth://` values to notes (writes OTP secrets into notes). |
| `--json-summary` | Print a machine-readable command summary. |
| `--verbose-safe` | Print extra, secret-free detail. |

`--json-summary` prints a machine-readable command summary. It does not generate
Bitwarden JSON import files.

Use `--strict` to treat warnings as failures. In strict mode, conversion stops
and writes no output if the input has warnings such as missing URLs, missing
usernames, malformed OTPAuth values, or duplicate candidates.

`--append-unknown-totp-to-notes` is off by default. When set, OTPAuth values that
are not `otpauth://` URIs are appended to the `notes` column, which writes those
OTP secrets into the output CSV. Only use it if you accept that.

## Known limitations

- No sync, no Bitwarden API, no comparison against your existing vault.
- No automatic de-duplication (candidates are only reported).
- Passkeys, Wi-Fi passwords, Sign in with Apple grants, attachments, cards, and
  identities are not imported.
- On Windows, file permissions are not hardened (MVP); protect files manually.

## Cleanup after import

1. Import `bitwarden-import.csv` into Bitwarden (choose the Bitwarden CSV format).
2. Confirm the item count and spot-check a few records.
3. Delete the Apple export CSV.
4. Delete the Bitwarden import CSV.
5. Empty the trash securely if desired.

The `conversion-report.txt` is sanitized by default and may be kept.

## Troubleshooting

- **"Unrecognized CSV header"**: the input header must be exactly
  `Title,URL,Username,Password,Notes,OTPAuth`. Re-export from Apple Passwords.
- **"output file already exists"**: pass `--overwrite`.
- **"Input file is not valid UTF-8"**: re-export the file; it must be UTF-8.
- **TOTP not imported**: only values beginning with `otpauth://` are imported;
  others are reported as malformed (see the report).

## Development

Run the test suite from the repository root:

```bash
python -m unittest
```

Equivalent explicit discovery:

```bash
python -m unittest discover -s tests
```

## License

MIT. See [LICENSE](LICENSE).
