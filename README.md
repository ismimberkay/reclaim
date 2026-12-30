# Reclaim

[![CI](https://github.com/ismimberkay/reclaim/actions/workflows/ci.yml/badge.svg)](https://github.com/ismimberkay/reclaim/actions/workflows/ci.yml)
[![Rust + Tauri v2](https://img.shields.io/badge/Stack-Rust%20%2B%20Tauri%20v2%20%2B%20React%2019-DEA584?style=flat-square)](#setup--development)
[![Local-Only](https://img.shields.io/badge/Execution-Local--Only-2F855A?style=flat-square)](#data--privacy)
[![Version: v1.0.0](https://img.shields.io/badge/Version-v1.0.0-2563EB?style=flat-square)](https://github.com/ismimberkay/reclaim/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-475569?style=flat-square)](#license)

<p align="center">
  <a href="https://berkaymanci.cloud/"><img src="https://img.shields.io/badge/WEB-berkaymanci.cloud-0F172A?style=for-the-badge&labelColor=1E293B" alt="berkaymanci.cloud" /></a>
  <a href="mailto:contact@berkaymanci.cloud"><img src="https://img.shields.io/badge/MAIL-contact%40berkaymanci.cloud-2563EB?style=for-the-badge&labelColor=1E293B" alt="contact@berkaymanci.cloud" /></a>
</p>

**A Windows desktop and CLI tool that discovers, verifies, optionally encrypts, and restores your full environment across clean Windows reinstalls—without copying caches, AI weights, or breaking Windows 10 to Windows 11 upgrades.**

Built with **Rust**, **Tauri v2**, **React 19**, **TypeScript**, and **Tailwind CSS v4** for Windows 10 and Windows 11 (x64). Everything runs locally on your machine: discovery, SHA-256 verification, AES-256-GCM vault encryption, and Chromium LevelDB LocalStorage extraction happen offline with zero telemetry or cloud accounts.

> **Quick Start:** Build both binaries (`1.0.0`) with `pnpm install; pnpm build; cargo build --release -p reclaim-cli -p reclaim`, place `reclaim-cli.exe` alongside `reclaim.exe` (or under `binaries/` or `resources/`), then launch `reclaim.exe` for the bilingual (`TR`/`EN`) GUI or run `reclaim-cli.exe scan --json` from PowerShell.

---

## Quick Navigation

**For Users:** [Why This App?](#why-this-app) · [Installation](#installation-releases--portable) · [Features](#features) · [CLI & Agent Usage](#cli--agent-usage) · [Data & Privacy](#data--privacy) · [Known Limitations](#known-limitations) · [Changelog](CHANGELOG.md)  
**For Developers:** [Setup & Development](#setup--development) · [Project Structure](#project-structure) · [Recipes Format](#recipes-format) · [Tests](#tests) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [License](#license)

---

## Why This App?

* **Auto-discovery instead of brittle paths:** Dynamically detects physical disks, Steam `libraryfolders.vdf` libraries, Chromium and Gecko browser profiles, Unreal Engine saves, localized/OneDrive `User Shell Folders`, custom portable Windows services (with bundled `.sys` drivers and sibling DLLs), and community JSON recipes instead of hardcoding drive letters or usernames.
* **Safe across OS upgrades and partial setups:** Every Windows setting and mod is tagged `common`, `win10_only`, or `win11_only` so Windows 10 taskbar tweaks stay disabled on Windows 11; missing targets (uninstalled games or uncloned Git repos) queue in `pending_restores.json` instead of creating empty folders.
* **Verifiable, recoverable, and agent-ready:** Produces self-describing backups (`manifest.json`, `checksums.sha256`, `RESTORE_GUIDE.md`), optional chunked AES-256-GCM vaults locked by an auto-generated 54-character Crockford Base32 key, per-module rollback journals, and a companion `--json` CLI for AI agents.

---

## Installation (Releases / Portable)

Prebuilt Windows x64 archives and NSIS installers are published on the [GitHub Releases](https://github.com/ismimberkay/reclaim/releases/latest) page alongside `SHA256SUMS.txt`:

1. **Portable ZIP (`Reclaim-v*-windows-x64-portable.zip`):** Extract `reclaim.exe` and `reclaim-cli.exe` into the same folder (or onto a backup USB drive) and launch `reclaim.exe`.
2. **NSIS Installer (`Reclaim_*_x64-setup.exe`):** Per-machine Windows installer with `EN`/`TR` language selection that installs `reclaim.exe` together with companion `binaries\reclaim-cli.exe` under `Program Files`.

Verify downloaded archives against `SHA256SUMS.txt` in PowerShell:

```powershell
Get-FileHash -Algorithm SHA256 .\Reclaim-v1.0.0-windows-x64-portable.zip
```

> **Unsigned Windows binaries & SmartScreen:** Release binaries are currently unsigned (no commercial Authenticode certificate). Windows Defender SmartScreen may display *"Windows protected your PC"* on first launch—click **More info → Run anyway** after verifying `SHA256SUMS.txt`, or build locally from source below.

---

## Desktop Views

The desktop interface organizes workflows into six views, switchable between Dark and Light modes, Warm Stone and Neutral Carbon surfaces, four WCAG AA OKLCH accents (`terracotta`, `indigo`, `steel`, `teal`), and `TR`/`EN` locales:

* **Home Dashboard:** Displays OS build and activation channel, hardware summary, physical disk layout, auto-detected backups across local and removable drives, and active pending/rollback counts.
* **Backup Wizard:** Runs 9-module environment discovery with per-app and hardware/driver drawers, checks destination disks against the system drive, guides the 54-character Crockford Base32 recovery key ceremony, detects locking processes via Windows Restart Manager, and verifies written SHA-256 checksums.
* **Restore Wizard:** Unlocks encrypted or plaintext backups, flags `win10_only`/`win11_only` items across OS upgrades, previews file actions in an expanded 6-phase Dry-Run table, delegates admin-only steps to the on-demand UAC worker, and streams phase progress.
* **Verify:** Runs offline SHA-256 and chunked AES-256-GCM integrity verification against any backup folder.
* **Pending Queue & Rollback:** Rescans, remaps, and applies deferred items from `pending_restores.json`, or undoes completed restore sessions per module or per phase from `%LOCALAPPDATA%\Reclaim\Rollbacks` (and `%ProgramData%\Reclaim\Rollbacks` for elevated operations).

---

## Setup & Development

**Requirements:** Windows 10/11 (x64), Rust 1.94+ (MSVC toolchain), Node.js 20.19+ (or 22.12+), pnpm 10.26+, WebView2 Runtime (preinstalled on Windows 11 and updated Windows 10). Administrator rights are requested on demand via UAC only for protected restore steps.

```powershell
pnpm install
pnpm typecheck
pnpm test
pnpm build
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p reclaim-cli -p reclaim
```

Run the Tauri development app:

```powershell
pnpm dev
```

In a second terminal:

```powershell
cargo run -p reclaim --no-default-features
```

> `--no-default-features` disables `custom-protocol` so Tauri loads Vite's dev server (`http://127.0.0.1:1427`). For production binaries (`cargo build --release --locked -p reclaim`), run `pnpm build` first so `dist/` exists before compiling `reclaim`.

Build both binaries, package a portable ZIP, or build the NSIS installer locally:

```powershell
pnpm build:all
pnpm package:portable
pnpm build:nsis
```

### Companion `reclaim-cli.exe` Bundling

Both portable folders and NSIS installs expect `reclaim-cli.exe` beside `reclaim.exe` so the unelevated desktop GUI can spawn the on-demand UAC elevated worker and bundle both binaries on `--copy-self`. At runtime `reclaim.exe` searches these locations in order relative to its own directory:

1. `<exe-dir>\reclaim-cli.exe`
2. `<exe-dir>\binaries\reclaim-cli.exe` (or `reclaim-cli-x86_64-pc-windows-msvc.exe`)
3. `<exe-dir>\resources\reclaim-cli.exe`
4. `<exe-dir>\reclaim-cli-x86_64-pc-windows-msvc.exe`

---

## Features

| Area | Capability |
|---|---|
| **Discovery Engine (9 Modules)** | Scans Winget/Scoop (with buckets)/Chocolatey/Store/Uninstall Registry/CLI toolchains, Chromium & Gecko browsers, Steam libraries & `userdata`, `AppData`/`LocalLow`/`Documents`/`Public`/`ProgramData` & Unreal Engine saves, 18 built-in app/mod recipes (+ runtime `./recipes/` overrides), developer dotfiles & `.env` roots, ComfyUI custom nodes, OS-tagged Windows settings & portable services, Network/VPN profiles, hardware/driver metadata, and localized/OneDrive personal folders. |
| **Smart Exclusions** | Automatically skips browser/app caches (`Cache`, `Code Cache`, `GPUCache`, `Dawn*Cache`, `ShaderCache`), `node_modules`, `.venv`, build outputs, binary drivers, OneDrive online-only placeholders (`RECALL_ON_DATA_ACCESS`/`RECALL_ON_OPEN`/`OFFLINE` via metadata only), Steam screenshot folders over 50 MB (configurable), AI model weights (`.safetensors`, `.gguf`, `.ckpt`, `.pt`, `.pth`, `.onnx`, and large/AI-directory `.bin` files while preserving small game save `.bin` files), and lean excludes for `.gemini` / `.lmstudio` workspaces. |
| **Vault Encryption & Verification** | Optional `AES-256-GCM` encryption using 64 KB chunks, unique 96-bit `OsRng` nonces, `HKDF-SHA256` per-file subkeys (`reclaim:v1:file:<id>`), chunk-index + final-flag AAD, UUID vault filenames, encryption-downgrade protection, and an auto-generated 54-character Crockford Base32 key (52 key chars + 2 CRC-10 chars). Full `SHA-256` verification via `checksums.sha256` / `checksums.sha256.enc`, plus authenticated copied-binary verification on `--copy-self` (`binaries.sha256.enc` on encrypted backups, or `binaries.sha256` on unencrypted backups—not an Authenticode code signature). |
| **Browser & LocalStorage Extraction** | Copies Gecko profiles directly (cache-free); captures Chromium bookmarks, per-profile extension settings, IndexedDB, `extensions_inventory.json` (Chrome Web Store URLs + unpacked paths), and extracts readable JSON dumps from Chromium LevelDB `Local Storage` via a pure-Rust Snappy + SSTable + WAL parser. |
| **Phased Restore & Rollback** | Strict 6-phase restore order: **Phase 1** (portable tools & custom services), **Phase 2** (Apps/Toolchains + optional official Microsoft VC++/DirectX/.NET runtimes via user & elevated installers), **Phases 3–6** (OS-checked Windows Settings & recipe registry keys, Wi-Fi/DNS/VPN without leaving cleartext Wi-Fi keys in `RestoredMetadata`, admin-protected files via UAC worker, Dev/Dotfiles, AppData with OBS scene JSON path rewriting, Game Saves, Browsers, Personal Local). Includes expanded Dry-Run preview, Restart Manager detection, persistent `pending_restores.json` queue, and granular per-module/phase rollback journals. |
| **Desktop UI & Localization** | Tauri v2 + React 19 desktop interface with tightened CSP, Warm Stone & Neutral Carbon surfaces, Dark & Light modes, 4 WCAG AA contrast-checked OKLCH accents, 100% `TR`/`EN` parity via `i18next`, per-app picker drawer, hardware/driver report drawer, and keyboard shortcuts (`Ctrl+F`, `Esc`, arrow navigation). |

---

## CLI & Agent Usage

`reclaim-cli.exe` (`1.0.0`) uses the Windows `console` subsystem for clean stdout/stderr and exit codes. Recovery keys are supplied via `--key-env` or `--key-stdin` (never as raw CLI flags).

```powershell
# Scan current machine and output structured JSON
.\reclaim-cli.exe scan --json

# Create an encrypted, SHA-256 verified backup with portable self-copy
.\reclaim-cli.exe backup --dest E:\Backups --encrypt --key-out D:\reclaim-recovery.txt --copy-self --verify --json
```

Inspect, verify, and preview restore with the key in a Windows PowerShell environment variable:

```powershell
$env:RECLAIM_KEY = "<54-char-recovery-key>"
.\reclaim-cli.exe verify E:\Backups\ReclaimBackup_2026-12-20_081500 --key-env RECLAIM_KEY --json
.\reclaim-cli.exe inspect E:\Backups\ReclaimBackup_2026-12-20_081500 --key-env RECLAIM_KEY --json
.\reclaim-cli.exe restore E:\Backups\ReclaimBackup_2026-12-20_081500 --dry-run --key-env RECLAIM_KEY --json

# Manage deferred pending restores and rollback sessions
.\reclaim-cli.exe pending list --json
.\reclaim-cli.exe pending rescan --json
.\reclaim-cli.exe pending remap --id <entry-id> --path D:\Games\Target --json
.\reclaim-cli.exe pending apply --id <entry-id> --key-env RECLAIM_KEY --json
.\reclaim-cli.exe rollback list --json
.\reclaim-cli.exe rollback undo --session <session-id> --module <module-id> --json
```

Or from Windows Command Prompt (`cmd.exe`):

```cmd
set RECLAIM_KEY=<54-char-recovery-key>
reclaim-cli.exe verify E:\Backups\ReclaimBackup_2026-12-20_081500 --key-env RECLAIM_KEY --json
```

When invoked unelevated on a command that requires Administrator privileges, `reclaim-cli.exe` exits non-zero immediately with `{ "error": "elevation_required", "admin_items": [...] }` instead of blocking on a UAC dialog. Pass `--skip-admin` to apply user-level items only.

### `--json` Output Contract

- **Success (exit code `0`):** Writes a single formatted JSON object to `stdout` and leaves `stderr` empty.
- **Failure (non-zero exit code):** Writes `{ "error": "<code>", "message": "...", "admin_items": [...] }` (`message` and `admin_items` omitted when absent) to `stdout` and leaves `stderr` empty so scripts and agents can parse `stdout` unconditionally.

### `--selection` JSON Schema

Pass `--selection path\to\selection.json` to `reclaim-cli.exe backup` (UTF-8 with or without BOM supported; all fields are optional and default to empty/`false`/`null`):

```json
{
  "item_ids": ["browser_brave", "obs-studio", "windows_settings_common"],
  "package_ids": ["Git.Git", "Microsoft.PowerToys"],
  "custom_folders": ["D:\\Projects\\dotfiles"],
  "extra_env_roots": ["D:\\Projects"],
  "include_essential_runtimes": true,
  "steam_screenshot_cap_mb": 50,
  "user_note": "Pre-reinstall backup"
}
```

---

## Data & Privacy

| Source | Data Provided | Storage |
|---|---|---|
| **Local Filesystem & Registry** | App configs, saves, dotfiles, curated `HKCU`/`HKLM` & allowlisted recipe keys, portable services, scheduled tasks | Written only to user-chosen backup destination (`payload/` or encrypted `vault/`) |
| **WMI/CIM & `netsh wlan`** | Hardware/driver version metadata, Wi-Fi profiles/keys (exported only during backup, never on scan), DNS settings | Local backup folder only; sensitive items prompt for encryption and Wi-Fi keys are never written to `RestoredMetadata` on restore |
| **Package Managers (`winget`, `npm`, `pip`, `cargo`, `gh`, `scoop`, `choco`)** | Installed package identifiers & extension IDs | Local JSON manifests; during Phase 2 restore, package managers fetch selected packages from their configured registries |
| **GitHub Releases API** (`api.github.com/repos/ismimberkay/reclaim/releases/latest`) | Latest release tag and notes only on manual update check in the top bar (`8 s` timeout, `512 KB` response cap; release URLs allowlisted to `https://github.com/ismimberkay/reclaim/releases/*`) | None (fetched on demand only) |

| Privilege / Permission | Why it is needed |
|---|---|
| **Standard User (Default GUI)** | Keeps WebView2 drag-and-drop functional and ensures `%USERPROFILE%`, `%APPDATA%`, and `HKCU` resolve to the real user account. |
| **On-Demand Elevated Worker (`ShellExecuteW runas`)** | Applies `hosts`, `HKLM` keys, portable Windows services, scheduled tasks, Wi-Fi/DNS profiles, elevated Phase 2 packages/runtimes, and admin-protected files (`Windhawk`, `WinRAR`, `MSI Afterburner`, `RTSS`, `Equalizer APO`, `Everything`, `ICC Profiles`, `ProgramData\Steam`) over an ACL-restricted local named pipe (`FILE_FLAG_FIRST_PIPE_INSTANCE`, client PID/exe check, token file ACL restricting other local users, domain-separated mutual SHA-256 proofs). |
| **Tauri Dialog Plugin** | Native Windows folder and recovery-card save dialogs (`src-tauri/capabilities/default.json`). |

Nothing is transmitted to any Reclaim server; discovery, backup, inspection, encryption, and SHA-256 verification work completely offline with zero telemetry or background network calls. Reclaim contacts `api.github.com` only when you explicitly run a manual update check from the top bar.

---

## Recipes Format

Reclaim ships with **18 built-in recipes** in `recipes/*.json`:

`vencord`, `obs-studio`, `lghub`, `windhawk`, `taskbarx`, `qbittorrent`, `winrar`, `msi-afterburner`, `rtss`, `powertoys`, `trados-studio`, `everything`, `equalizer-apo`, `ds4windows`, `dualsensex`, `flameshot`, `windows-terminal`, `sticky-notes`

You can override or add recipes at runtime by placing `.json` files in `./recipes/` beside `reclaim.exe` or `reclaim-cli.exe` (both GUI and CLI load `./recipes/` automatically when present).

Supported path tokens:

`{USERPROFILE}`, `{APPDATA}`, `{LOCALAPPDATA}`, `{LOCALLOW}`, `{DOCUMENTS}`, `{PUBLIC_DOCUMENTS}`, `{DESKTOP}`, `{PICTURES}`, `{DOWNLOADS}`, `{VIDEOS}`, `{MUSIC}`, `{SAVED_GAMES}`, `{PROGRAMDATA}`, `{PROGRAMFILES}`, `{PROGRAMFILES_X86}`, `{STEAM_USERDATA}`, `{STEAM_LIBRARY:<appid>}`, `{EXISTING_DIR:<path>}`

---

## Project Structure

<details><summary><strong>Repository Layout</strong></summary>

```text
reclaim/
├── Cargo.toml                  # Rust workspace (v1.0.0: reclaim-core, reclaim-win, reclaim-cli, src-tauri)
├── package.json                # React 19 + TypeScript + Tailwind v4 + Vitest frontend (v1.0.0)
├── LICENSE                     # MIT License
├── CONTRIBUTING.md             # Contributor & recipe authoring guide
├── SECURITY.md                 # Vulnerability reporting & security model
├── .github/workflows/ci.yml    # Windows CI (fmt, clippy, cargo test, release build, pnpm typecheck/test/build)
├── .github/workflows/release.yml # Tagged Windows release packaging (portable ZIP, NSIS installer, SHA256SUMS.txt)
├── recipes/                    # 18 embedded community app/mod JSON recipes
├── crates/
│   ├── reclaim-core/           # Models, path safety, exclusions, 54-char crypto vault, SHA-256, LevelDB, OBS, backup/restore/pending/rollback
│   ├── reclaim-win/            # OS/disk/license, path_guard, Restart Manager, cloud-only check, 9-module discovery, settings, elevated pipe worker
│   └── reclaim-cli/            # Console CLI & AI agent JSON interface + hidden --worker-pipe server
├── src-tauri/                  # Tauri v2 shell, 19 typed IPC commands, strict CSP & capabilities, IPC_CONTRACT.md
└── src/                        # Bilingual TR/EN React UI, OKLCH design system, 6 desktop views, Vitest tests
```

</details>

---

## Tests

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
pnpm typecheck; pnpm test; pnpm build
```

- **Rust workspace:** Unit & E2E integration tests across `reclaim-core` (crypto, CRC-10, chunked AEAD tampering, path safety, LevelDB, OBS, encrypted backup/restore/pending/rollback, 18-recipe disk-sync), `reclaim-win` (OS/license detection, disk grouping, `path_guard`, package allowlists, portable service & MSI filtering, named-pipe auth), `reclaim-cli` (real binary E2E), and `src-tauri` (IPC path/key/downgrade/dry-run/OBS/Chromium/rollback guards).
- **Frontend:** Vitest + Testing Library tests verifying 100% `tr.json`/`en.json` key parity and critical UI safety guards (clipboard failure handling, masked recovery key verification, sensitive unencrypted acknowledgment, Win10→Win11 confirmation modal, transactional App Picker, Rollback confirmation modal).

---

## Known Limitations

* **Chromium passwords & cookies (Windows DPAPI):** Saved browser passwords and session cookies cannot be decrypted across a clean Windows reinstall by file copy alone; export passwords as `.csv` or use browser Sync before formatting.
* **Companion `reclaim-cli.exe` required for unelevated GUI UAC delegation:** When running `reclaim.exe` unelevated, admin-protected restore steps (portable services, elevated packages/runtimes, `hosts`, `HKLM`, Wi-Fi/DNS, and `Program Files`/`ProgramData` recipes) delegate to companion `reclaim-cli.exe`. If `reclaim-cli.exe` is omitted from the app directory (`binaries/` or `resources/`), those admin steps are skipped with a warning unless `reclaim.exe` itself is launched elevated.
* **Store Appx reverse-DNS IDs:** Microsoft Store packages that expose only a `PackageFamilyName` without a matching `msstore` product ID are reported as manual installs rather than installed automatically via `winget`.
* **Windows-only:** macOS and Linux are outside v1 scope.

---

## License

MIT — see [LICENSE](LICENSE).
