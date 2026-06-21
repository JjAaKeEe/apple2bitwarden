# Contributing

Thanks for helping improve apple2bitwarden. A few ground rules keep this project
small, safe, and auditable.

## Never include real secrets

- Do not include real password exports, generated import files, or any secrets
  in issues, pull requests, screenshots, or tests.
- Use fake fixture data only. Synthetic example values like `user@example.test`
  and `https://example.com` are fine.

## Before submitting changes

- Run the test suite from the repository root:

```bash
python -m unittest
```

- Add or update tests when you change behavior, using fake data only.

## Project policy

- Keep the tool offline and dependency-free (standard library only) unless a
  future maintainer intentionally changes that policy.
- Prefer small, focused, auditable changes over large or clever ones.
