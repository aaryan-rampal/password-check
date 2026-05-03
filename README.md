# password_check

Local Bitwarden export analyzer. It reads Bitwarden JSON exports from `data/`,
decrypts password-protected exports in memory, and reports password hygiene issues.

## Usage

```sh
cargo run -- data/bitwarden_encrypted_export_20260503173229.json
```

If no paths are passed, every `.json` file under `data/` is analyzed:

```sh
cargo run
```

Encrypted exports prompt for the export password interactively. The prompt uses
masked input, so paste length is visible without echoing the password itself.

## Checks

- Reused passwords across login items
- Weak passwords using `zxcvbn`
- Passwords with old `passwordHistory[].lastUsedDate` signals
- Login items with no password

Plaintext vault data is not written to disk by this tool. `data/` is ignored by
git so exports do not get committed accidentally.
