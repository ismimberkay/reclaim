# Changelog

All notable changes to Reclaim are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-21

### Added

- **9-Module Windows Environment Discovery (`reclaim-win`):**
  - Package & toolchain scanning across Winget, Scoop (with buckets), Chocolatey, Microsoft Store, Uninstall Registry, npm, pip, cargo, gh, and VS Code extensions.
  - Browser profile discovery for Chromium-family browsers (bookmarks, extension inventory, IndexedDB, pure-Rust Snappy + SSTable + WAL LevelDB LocalStorage extraction) and Gecko browsers.
  - Steam `libraryfolders.vdf` & `userdata`, `AppData`/`LocalLow`/`Documents`/`Public`/`ProgramData`, and Unreal Engine game save discovery.
  - 18 built-in community app and mod recipes (`vencord`, `obs-studio`, `lghub`, `windhawk`, `taskbarx`, `qbittorrent`, `winrar`, `msi-afterburner`, `rtss`, `powertoys`, `trados-studio`, `everything`, `equalizer-apo`, `ds4windows`, `dualsensex`, `flameshot`, `windows-terminal`, `sticky-notes`) with runtime `./recipes/` override support.
  - Developer dotfiles, `.env` root scanning, ComfyUI custom nodes, OS-tagged Windows settings (`common`, `win10_only`, `win11_only`), portable Windows services with bundled drivers/DLLs, Wi-Fi/DNS/VPN profiles, hardware/driver metadata, and localized/OneDrive personal folders.
- **Smart Exclusions & Integrity (`reclaim-core`):**
  - Automatic exclusion of browser/app caches, `node_modules`, `.venv`, build outputs, OneDrive online-only placeholders (metadata-only check), configurable Steam screenshot caps, and AI model weights (`.safetensors`, `.gguf`, `.ckpt`, `.pt`, `.pth`, `.onnx`, and large/AI-directory `.bin` files).
  - Optional chunked `AES-256-GCM` vault encryption (64 KB chunks, 96-bit `OsRng` nonces, `HKDF-SHA256` per-file subkeys, chunk-index + final-flag AAD, UUID filenames, encryption-downgrade protection) using an auto-generated 54-character Crockford Base32 recovery key with CRC-10 check characters.
  - Full `SHA-256` verification via `checksums.sha256` / `checksums.sha256.enc` and authenticated `--copy-self` binary integrity via `binaries.sha256` / `binaries.sha256.enc`.
- **Phased Restore, Pending Queue & Rollback (`reclaim-core`, `reclaim-win`, `src-tauri`):**
  - Strict 6-phase restore pipeline with expanded Dry-Run preview, Restart Manager lock detection, OBS scene JSON path rewriting, explicit opt-in gates for startup entries, scheduled tasks, portable services, and per-item cross-OS compatibility overrides.
  - Least-privilege desktop GUI with on-demand UAC delegation to companion `reclaim-cli.exe` over an ACL-restricted local named pipe with PID/executable verification and mutual SHA-256 proofs.
  - Persistent `pending_restores.json` queue for missing targets (rescan, remap, apply) and granular per-module/per-phase rollback journals under `%LOCALAPPDATA%\Reclaim\Rollbacks` and `%ProgramData%\Reclaim\Rollbacks`.
- **Bilingual Desktop UI & Agent-Ready CLI (`src/`, `src-tauri/`, `reclaim-cli`):**
  - Tauri v2 + React 19 + Tailwind CSS v4 desktop application with Dark/Light modes, Warm Stone/Neutral Carbon surfaces, 4 WCAG AA OKLCH accents, 100% `EN`/`TR` localization, per-app picker drawer, hardware/driver report drawer, and recovery key ceremony with automatic clipboard scrubbing.
  - Console `reclaim-cli.exe` supporting `scan`, `backup`, `verify`, `inspect`, `restore`, `pending`, and `rollback` subcommands with structured `--json` output and `--key-env` / `--key-stdin` key delivery.
- **Packaging & CI/CD (`.github/workflows/`):**
  - Per-machine NSIS Windows x64 installer (`EN`/`TR` language selector) bundling companion `binaries\reclaim-cli.exe`, portable Windows x64 ZIP archive, and `SHA256SUMS.txt`.
  - GitHub Actions CI and tag-triggered Release workflows with pinned action SHAs, MSRV (`1.94.0`) verification, locked builds, and medium-integrity unelevated CLI privilege-guard E2E tests.
