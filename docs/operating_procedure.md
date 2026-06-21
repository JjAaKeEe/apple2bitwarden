# Operating procedure (manual user workflow)

This is the recommended end-to-end process for migrating from Apple Passwords to
Bitwarden using this tool.

## 1. Export from Apple Passwords

1. Open Apple Passwords on your Mac.
2. Export your passwords to a CSV file.
3. Save the export into a temporary local folder (not a synced cloud folder).

## 2. Inspect the export

```bash
apple2bitwarden inspect apple-passwords.csv
```

Review the summary: row count, rows with warnings, and duplicate candidates.

## 3. Convert

```bash
apple2bitwarden convert apple-passwords.csv bitwarden-import.csv
```

This writes:

- `bitwarden-import.csv` (the file you will import; permissions `0600` on POSIX).
- `conversion-report.txt` (sanitized; safe to keep or share).

Review `conversion-report.txt` before importing.

## 4. Import into Bitwarden

1. Open the Bitwarden web app or desktop app.
2. Go to Tools -> Import data.
3. Choose the **Bitwarden (csv)** format.
4. Select `bitwarden-import.csv` and import.

## 5. Verify

1. Confirm the imported item count roughly matches "Rows converted".
2. Spot-check several records, including any with TOTP.

## 6. Clean up

1. Delete the Apple export CSV.
2. Delete the Bitwarden import CSV.
3. Empty the trash securely if desired.
4. Keep only the sanitized report if you want a record of the migration.

## Optional flags worth knowing

- `--strict`: fail the conversion if any row has a warning (nothing is written).
- `--normalize-url`: tidy up schemeless URLs (off by default to protect autofill).
- `--no-totp`: skip importing TOTP entirely.
- `--json-summary`: machine-readable command summary for scripting (not a
  Bitwarden JSON import file).
