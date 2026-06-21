# Bitwarden import CSV schema

## Individual vault header

```
folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
```

## Column values

| Column           | Value |
| ---------------- | ----- |
| `folder`         | `--folder` value (default `Apple Passwords Backup`). |
| `favorite`       | `0` |
| `type`           | `login` |
| `name`           | Apple `Title`, with fallback logic (below). |
| `notes`          | Apple `Notes`. |
| `fields`         | blank |
| `reprompt`       | `0` |
| `login_uri`      | Apple `URL` (preserved by default). |
| `login_username` | Apple `Username`. |
| `login_password` | Apple `Password` (preserved exactly). |
| `login_totp`     | Apple `OTPAuth` if it begins with `otpauth://`, else blank. |

## Name fallback logic

1. If `Title` is present, use it.
2. Else if `URL` is present, use the hostname parsed from the URL.
3. Else use `Untitled Apple Password Row <row_number>`.

Fallback names are flagged in the report.

## URL handling

By default the URL is preserved exactly, because Bitwarden autofill matching can
depend on the original value. With `--normalize-url`, the value is trimmed and
`https://` is added only when the value is clearly a schemeless domain.

## TOTP handling

- Blank `OTPAuth` -> blank `login_totp`.
- `OTPAuth` beginning with `otpauth://` -> copied verbatim into `login_totp`.
- Other non-blank `OTPAuth` -> not imported; reported as malformed. Optionally
  appended to `notes` with `--append-unknown-totp-to-notes`.

## CSV quoting

Output is written with standard CSV quoting (RFC 4180 style, minimal quoting),
so fields containing commas, double quotes, or newlines are quoted and preserved
exactly. Row terminator is `\n`.
