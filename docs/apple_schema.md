# Apple Passwords CSV schema

Apple Passwords (macOS / iOS) can export saved logins to a CSV file. The
recognized header is:

```
Title,URL,Username,Password,Notes,OTPAuth
```

## Header handling

- A leading UTF-8 BOM is stripped from the first column name.
- Leading/trailing whitespace is trimmed from header names.
- An exact, case-sensitive match is preferred.
- A case-insensitive match is accepted but produces a warning.
- Any other header is a hard error; no conversion is performed.

## Columns

| Column     | Meaning                       | Mapped to (Bitwarden) |
| ---------- | ----------------------------- | --------------------- |
| `Title`    | Display name of the login     | `name`                |
| `URL`      | Website or app URL            | `login_uri`           |
| `Username` | Username or email             | `login_username`      |
| `Password` | Password value                | `login_password`      |
| `Notes`    | Notes attached to the login   | `notes`               |
| `OTPAuth`  | TOTP / 2FA auth URI           | `login_totp` (if valid) |

## Value preservation

Field **values** are never altered, with these explicit exceptions:

- `name` may fall back to a hostname or a generated placeholder when `Title` is
  blank (see [bitwarden_schema.md](bitwarden_schema.md)).
- `login_uri` is only changed when `--normalize-url` is passed.
- `login_totp` is populated only from `OTPAuth` values that begin with
  `otpauth://`.
- `notes` is only changed when `--append-unknown-totp-to-notes` is passed.

Commas, double quotes, embedded newlines, Unicode, emoji, and leading/trailing
whitespace inside values are all preserved exactly.

## Not exported / not supported

Apple's export does not include passkeys, Wi-Fi passwords, Sign in with Apple
grants, or attachments, so this tool cannot convert them.
