# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability` in this repository). Include:

- Affected component (`reclaim-core`, `reclaim-win`, `reclaim-cli`, `src-tauri`, or frontend)
- Clear reproduction steps or proof-of-concept
- Expected vs. actual security impact

You can expect an acknowledgement within 72 hours and a coordinated fix timeline before public disclosure.

## Security Model Overview

- **Local-only execution:** Discovery, encryption, SHA-256 verification, and restore run offline with zero telemetry.
- **Vault encryption:** Optional 256-bit `OsRng` recovery key encoded as 54-character Crockford Base32 (52 key chars + 2 CRC-10 chars), `HKDF-SHA256` per-file subkeys, and 64 KB chunked `AES-256-GCM` with chunk-index and final-flag AAD. Encryption downgrade attempts (providing a key for a vault claiming `encrypted: false`) fail closed.
- **Least-privilege GUI + on-demand UAC worker:** The desktop GUI runs unelevated and delegates admin-protected restore operations to `reclaim-cli.exe` over an ACL-restricted local named pipe (`FILE_FLAG_FIRST_PIPE_INSTANCE`, PID/executable verification, token file ACL restricting other local users and casual reads as defense in depth—while noting that same-user Windows processes inherently share the user/owner boundary—and domain-separated mutual SHA-256 proofs).
- **Restore safety:** Curated registry allowlists, System32 absolute-path binary resolution (`NoDefaultCurrentDirectoryInExePath=1`), symlink/reparse-point/traversal guards, and atomic writes with per-module rollback journals.
- **Copied-binary integrity (`binaries.sha256.enc` / `binaries.sha256`):** When `--copy-self` is enabled on an encrypted backup, both the GUI and CLI write an AES-256-GCM authenticated `binaries.sha256.enc` file under the vault recovery key (on unencrypted backups, copied-binary hashes are written to `binaries.sha256` without mutating `checksums.sha256`). Both `verify_backup` and `reclaim-cli verify` authenticate and verify copied executables against `binaries.sha256.enc` (or `binaries.sha256` on unencrypted backups) and fail verification (`missing_binary_checksums`) if executables exist in the backup root without a matching checksum entry. This protects against tampering or bitrot relative to the vault key, though it is **not** an Authenticode code signature for Windows SmartScreen.
- **Unsigned releases & Windows SmartScreen:** Prebuilt Windows binaries published via GitHub Releases are currently unsigned (no Authenticode code-signing certificate). Windows Defender SmartScreen may warn on first run. Users should verify release downloads against the published `SHA256SUMS.txt` file or build directly from source.
